"""Strictly read-only stdio JSON-RPC 2.0 MCP server for ProxyLens."""

from __future__ import annotations

from collections.abc import Callable
import json
from typing import Any, BinaryIO, TextIO

from proxylens import __version__
from proxylens.runner import run_diagnose, run_layers_fast, run_probe_url
from proxylens.sanitize import sanitize_report_dict
from proxylens.sysadapter import SystemAdapter

_DEFAULT_PROTOCOL_VERSION = "2024-11-05"
_SUPPORTED_PROTOCOL_VERSIONS: frozenset[str] = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18"}
)
_MAX_FRAME_BYTES = 10 * 1024 * 1024

READONLY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "proxylens_diagnose",
        "description": (
            "运行 ProxyLens 只读完整诊断（L1 进程端口握手、L2 7 层代理配置、"
            "L3 TUN/VPN 路由、L4 Hosts 与 DNS/Fake-IP、L5 时钟偏移与连通性对比及根因分析）。"
            "不修改任何系统设置，输出自动脱敏凭证。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "proxy": {
                    "type": "string",
                    "description": "可选：手动指定代理 URL 覆盖自动探测（如 http://127.0.0.1:7890）",
                },
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "可选：自定义经代理探测的目标 URL 列表",
                },
                "direct_targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "可选：自定义直连基线目标 URL 列表",
                },
                "no_direct_baseline": {
                    "type": "boolean",
                    "description": "可选：是否跳过直连基线探测（默认 false）",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "proxylens_check_layers",
        "description": (
            "运行 ProxyLens 快速只读检查（仅 L1 进程/端口与 L2 7 层代理配置，"
            "不调用 PowerShell，不修改任何系统设置，输出自动脱敏凭证）。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "proxylens_probe_url",
        "description": (
            "对单个目标 URL 执行只读双路连通性探测（直连 vs 当前活跃代理），"
            "返回脱敏后的状态码、耗时与错误信息。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "必填：待探测的目标 URL（http/https）",
                },
                "proxy": {
                    "type": "string",
                    "description": "可选：手动指定代理 URL 覆盖自动探测",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
]

_READONLY_TOOL_NAMES: frozenset[str] = frozenset(tool["name"] for tool in READONLY_TOOLS)


def _sanitize_text(text: str) -> str:
    return str(sanitize_report_dict({"text": text}, share_safe=False)["text"])


def _jsonrpc_result(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _jsonrpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": code, "message": _sanitize_text(message)},
    }


def _tool_error_result(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": _sanitize_text(message)}],
        "isError": True,
    }


def _to_sanitized_dict(result: Any) -> dict[str, Any]:
    if hasattr(result, "to_dict") and callable(result.to_dict):
        raw = result.to_dict()
    elif isinstance(result, dict):
        raw = result
    else:
        raise TypeError(f"Unsupported diagnostic result type: {type(result).__name__}")
    return sanitize_report_dict(dict(raw), share_safe=False)


def _validate_str_list(value: Any, field_name: str) -> tuple[list[str] | None, str | None]:
    if value is None:
        return None, None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None, f"参数 {field_name} 必须是字符串数组或 null"
    return list(value), None


class McpServer:
    """Strictly read-only MCP stdio server exposing exactly 3 diagnostic tools."""

    def __init__(
        self,
        diagnose_fn: Callable[..., Any] | None = None,
        layers_fn: Callable[..., Any] | None = None,
        probe_url_fn: Callable[..., Any] | None = None,
        adapter: SystemAdapter | None = None,
    ) -> None:
        self._diagnose_fn: Callable[..., Any] = diagnose_fn or run_diagnose
        self._layers_fn: Callable[..., Any] = layers_fn or run_layers_fast
        self._probe_url_fn: Callable[..., Any] = probe_url_fn or run_probe_url
        self._adapter: SystemAdapter | None = adapter

    def _call_diagnose(self, msg_id: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        allowed = {"proxy", "targets", "direct_targets", "no_direct_baseline"}
        extra = sorted(set(arguments) - allowed)
        if extra:
            return _jsonrpc_error(msg_id, -32602, f"Unexpected arguments: {', '.join(extra)}")

        proxy = arguments.get("proxy")
        if proxy is not None and not isinstance(proxy, str):
            return _jsonrpc_error(msg_id, -32602, "参数 proxy 必须是字符串或 null")

        targets, targets_err = _validate_str_list(arguments.get("targets"), "targets")
        if targets_err is not None:
            return _jsonrpc_error(msg_id, -32602, targets_err)

        direct_targets, direct_err = _validate_str_list(
            arguments.get("direct_targets"), "direct_targets"
        )
        if direct_err is not None:
            return _jsonrpc_error(msg_id, -32602, direct_err)

        no_direct = arguments.get("no_direct_baseline", False)
        if not isinstance(no_direct, bool):
            return _jsonrpc_error(msg_id, -32602, "参数 no_direct_baseline 必须是布尔值")

        result = self._diagnose_fn(
            adapter=self._adapter,
            proxy_override=proxy,
            proxy_targets=targets,
            direct_targets=direct_targets,
            no_direct_baseline=no_direct,
        )
        safe = _to_sanitized_dict(result)
        return _jsonrpc_result(
            msg_id,
            {
                "content": [{"type": "text", "text": json.dumps(safe, ensure_ascii=False)}],
                "isError": False,
            },
        )

    def _call_layers(self, msg_id: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        if arguments:
            extra = sorted(arguments)
            return _jsonrpc_error(msg_id, -32602, f"Unexpected arguments: {', '.join(extra)}")

        result = self._layers_fn(adapter=self._adapter)
        safe = _to_sanitized_dict(result)
        return _jsonrpc_result(
            msg_id,
            {
                "content": [{"type": "text", "text": json.dumps(safe, ensure_ascii=False)}],
                "isError": False,
            },
        )

    def _call_probe_url(self, msg_id: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        allowed = {"url", "proxy"}
        extra = sorted(set(arguments) - allowed)
        if extra:
            return _jsonrpc_error(msg_id, -32602, f"Unexpected arguments: {', '.join(extra)}")

        url = arguments.get("url")
        if not isinstance(url, str) or not url.strip():
            return _jsonrpc_error(msg_id, -32602, "参数 url 必须为非空字符串")

        proxy = arguments.get("proxy")
        if proxy is not None and not isinstance(proxy, str):
            return _jsonrpc_error(msg_id, -32602, "参数 proxy 必须是字符串或 null")

        result = self._probe_url_fn(
            url.strip(),
            adapter=self._adapter,
            proxy_override=proxy,
        )
        safe = _to_sanitized_dict(result)
        return _jsonrpc_result(
            msg_id,
            {
                "content": [{"type": "text", "text": json.dumps(safe, ensure_ascii=False)}],
                "isError": False,
            },
        )

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 message and return a response dict or ``None``."""
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")

        has_id = "id" in msg
        msg_id = msg.get("id")
        if has_id and (
            isinstance(msg_id, bool)
            or (msg_id is not None and not isinstance(msg_id, (str, int)))
        ):
            return _jsonrpc_error(None, -32600, "Invalid Request: invalid id type")

        if not has_id:
            # Notifications (including notifications/initialized) must never produce a response.
            return None

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(msg_id, -32600, "Invalid Request: method must be a string")

        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _jsonrpc_error(msg_id, -32602, "Invalid params: expected object")

        if method == "initialize":
            requested = params.get("protocolVersion")
            version = (
                requested
                if isinstance(requested, str) and requested in _SUPPORTED_PROTOCOL_VERSIONS
                else _DEFAULT_PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                msg_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "proxylens", "version": __version__},
                },
            )

        if method == "ping":
            return _jsonrpc_result(msg_id, {})

        if method == "tools/list":
            return _jsonrpc_result(msg_id, {"tools": READONLY_TOOLS})

        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name.strip():
                return _jsonrpc_error(msg_id, -32602, "Invalid params: tool name is required")
            tool_name = name.strip()
            if tool_name not in _READONLY_TOOL_NAMES:
                return _jsonrpc_result(
                    msg_id,
                    _tool_error_result(
                        f"拒绝调用：工具 '{tool_name}' 不存在或被禁止。"
                        "ProxyLens MCP 为严格只读模式（read-only），仅允许调用 "
                        "proxylens_diagnose / proxylens_check_layers / proxylens_probe_url。"
                    ),
                )

            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error(msg_id, -32602, "Invalid params: arguments must be an object")

            try:
                if tool_name == "proxylens_diagnose":
                    return self._call_diagnose(msg_id, arguments)
                if tool_name == "proxylens_check_layers":
                    return self._call_layers(msg_id, arguments)
                return self._call_probe_url(msg_id, arguments)
            except Exception as exc:
                return _jsonrpc_result(
                    msg_id,
                    _tool_error_result(f"工具执行失败 ({tool_name}): {exc}"),
                )

        return _jsonrpc_error(msg_id, -32601, f"Method not found: {method}")

    @staticmethod
    def _log_stderr(stderr_text: TextIO | None, message: str) -> None:
        if stderr_text is None:
            return
        try:
            stderr_text.write(f"[proxylens-mcp] {_sanitize_text(message)}\n")
            stderr_text.flush()
        except OSError:
            pass

    @staticmethod
    def _write_frame(
        stdout_bin: BinaryIO,
        payload: dict[str, Any],
        *,
        use_content_length: bool,
    ) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if use_content_length:
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            stdout_bin.write(header + encoded)
        else:
            stdout_bin.write(encoded + b"\n")
        stdout_bin.flush()

    @staticmethod
    def _read_exact(stdin_bin: BinaryIO, length: int) -> bytes | None:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = stdin_bin.read(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def serve_streams(
        self,
        stdin_bin: BinaryIO,
        stdout_bin: BinaryIO,
        stderr_text: TextIO | None = None,
    ) -> None:
        """Serve JSON-RPC 2.0 over binary stdio supporting newline and Content-Length framing."""
        while True:
            first_line = stdin_bin.readline()
            if not first_line:
                break
            if not first_line.strip():
                continue

            if first_line.lower().startswith(b"content-length:"):
                use_content_length = True
                headers: dict[str, str] = {}
                cur_line = first_line
                header_ok = True
                while cur_line not in (b"\r\n", b"\n", b""):
                    if b":" not in cur_line:
                        header_ok = False
                        break
                    key_bytes, val_bytes = cur_line.split(b":", 1)
                    headers[key_bytes.decode("latin-1").strip().lower()] = (
                        val_bytes.decode("latin-1").strip()
                    )
                    cur_line = stdin_bin.readline()
                    if not cur_line:
                        header_ok = False
                        break

                if not header_ok:
                    self._log_stderr(stderr_text, "Malformed or truncated Content-Length headers")
                    self._write_frame(
                        stdout_bin,
                        _jsonrpc_error(None, -32700, "Parse error: invalid Content-Length headers"),
                        use_content_length=True,
                    )
                    break

                raw_len = headers.get("content-length", "")
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._log_stderr(stderr_text, f"Invalid Content-Length header: {raw_len!r}")
                    self._write_frame(
                        stdout_bin,
                        _jsonrpc_error(None, -32700, "Parse error: invalid Content-Length value"),
                        use_content_length=True,
                    )
                    break

                if content_length < 0 or content_length > _MAX_FRAME_BYTES:
                    self._log_stderr(stderr_text, f"Content-Length out of bounds: {content_length}")
                    self._write_frame(
                        stdout_bin,
                        _jsonrpc_error(None, -32700, "Parse error: Content-Length out of bounds"),
                        use_content_length=True,
                    )
                    break

                raw_body = self._read_exact(stdin_bin, content_length)
                if raw_body is None:
                    self._log_stderr(stderr_text, "Unexpected EOF while reading framed body")
                    break
            else:
                use_content_length = False
                raw_body = first_line

            try:
                decoded = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                self._log_stderr(stderr_text, f"JSON parse error: {exc}")
                self._write_frame(
                    stdout_bin,
                    _jsonrpc_error(None, -32700, "Parse error"),
                    use_content_length=use_content_length,
                )
                continue

            try:
                response = self.handle_message(decoded)
            except Exception as exc:  # pragma: no cover - defensive guard
                self._log_stderr(stderr_text, f"Unhandled MCP error: {exc}")
                req_id = decoded.get("id") if isinstance(decoded, dict) and "id" in decoded else None
                response = _jsonrpc_error(req_id, -32603, f"Internal error: {exc}")

            if response is not None:
                self._write_frame(
                    stdout_bin,
                    response,
                    use_content_length=use_content_length,
                )
