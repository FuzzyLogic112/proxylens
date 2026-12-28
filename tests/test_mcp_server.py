from __future__ import annotations

import io
import json
import unittest
from typing import Any

from proxylens import __version__
from proxylens.models import (
    DiagnosticReport,
    L1Result,
    L2Result,
    LayerEntry,
    ProxyEndpoint,
)


def _make_cred_report(mode: str = "full") -> DiagnosticReport:
    ep = ProxyEndpoint(
        raw_redacted="http://alice:supersecret@127.0.0.1:7890",
        scheme="http",
        host="127.0.0.1",
        port=7890,
        scope="loopback",
        has_credentials=True,
        source="env:user:HTTP_PROXY",
    )
    l1 = L1Result(processes=[], listening_ports=[], active_proxy_ports=[], status="ok")
    l2 = L2Result(
        layers=[
            LayerEntry(
                layer="env",
                enabled=True,
                endpoints=[ep],
                pac_url="http://bob:pacsecret@127.0.0.1:8080/proxy.pac",
                pac_has_credentials=True,
                status="warn",
                note="found http://charlie:notesecret@127.0.0.1:7890",
            )
        ],
        status="warn",
    )
    return DiagnosticReport(
        meta={
            "version": __version__,
            "timestamp": "2026-12-28T00:00:00+00:00",
            "platform": "win32",
            "hostname": "TEST-HOST",
            "mode": mode,
            "active_proxy": "http://alice:supersecret@127.0.0.1:7890",
        },
        l1=l1,
        l2=l2,
        l3=None,
        l4=None,
        l5=None,
        findings=[],
        fix_actions=[],
        duration_ms=12,
        mode=mode,  # type: ignore[arg-type]
    )


def _frame_content_length(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _parse_mixed_stream(raw: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    pos = 0
    total = len(raw)
    while pos < total:
        while pos < total and raw[pos : pos + 1] in (b"\r", b"\n"):
            pos += 1
        if pos >= total:
            break
        if raw[pos:].lower().startswith(b"content-length:"):
            header_end = raw.find(b"\r\n\r\n", pos)
            sep_len = 4
            if header_end == -1:
                header_end = raw.find(b"\n\n", pos)
                sep_len = 2
            assert header_end != -1, f"Unterminated Content-Length header in {raw[pos:]!r}"
            header_block = raw[pos:header_end].decode("ascii")
            length = -1
            for line in header_block.splitlines():
                if line.lower().startswith("content-length:"):
                    length = int(line.split(":", 1)[1].strip())
            assert length >= 0, f"Missing Content-Length value in {header_block!r}"
            body_start = header_end + sep_len
            body_end = body_start + length
            body = raw[body_start:body_end]
            assert len(body) == length, "Truncated Content-Length body"
            messages.append(json.loads(body.decode("utf-8")))
            pos = body_end
        else:
            nl = raw.find(b"\n", pos)
            if nl == -1:
                line = raw[pos:]
                pos = total
            else:
                line = raw[pos:nl]
                pos = nl + 1
            if line.strip():
                messages.append(json.loads(line.decode("utf-8")))
    return messages


class McpServerTests(unittest.TestCase):
    def test_mcp_initialize_and_tools_list_exposes_exactly_3_readonly_tools(self) -> None:
        from proxylens.mcp_server import READONLY_TOOLS, McpServer

        server = McpServer(
            diagnose_fn=lambda **_: _make_cred_report("full"),
            layers_fn=lambda **_: _make_cred_report("layers_fast"),
            probe_url_fn=lambda url, **_: {"url": url, "direct": {"ok": True}, "via_proxy": None},
        )

        init_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "unit-test", "version": "0.1"},
                },
            }
        )
        assert init_resp is not None
        self.assertEqual(init_resp["jsonrpc"], "2.0")
        self.assertEqual(init_resp["id"], 1)
        self.assertEqual(init_resp["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "proxylens")
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], __version__)
        self.assertIn("tools", init_resp["result"]["capabilities"])

        # Notifications without "id" must produce no response.
        notif_resp = server.handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        self.assertIsNone(notif_resp)

        ping_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping_resp is not None
        self.assertEqual(ping_resp["result"], {})

        list_resp = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert list_resp is not None
        tools = list_resp["result"]["tools"]
        self.assertEqual(len(READONLY_TOOLS), 3)
        self.assertEqual(len(tools), 3)
        self.assertEqual(
            [tool["name"] for tool in tools],
            [
                "proxylens_diagnose",
                "proxylens_check_layers",
                "proxylens_probe_url",
            ],
        )
        probe_schema = tools[2]["inputSchema"]
        self.assertEqual(probe_schema["required"], ["url"])
        self.assertNotIn("proxylens_apply_fix", {t["name"] for t in tools})

    def test_mcp_supports_both_newline_jsonrpc_and_content_length_framing_with_clean_stdout(self) -> None:
        from proxylens.mcp_server import McpServer

        server = McpServer(
            diagnose_fn=lambda **_: _make_cred_report("full"),
            layers_fn=lambda **_: _make_cred_report("layers_fast"),
            probe_url_fn=lambda url, **_: {"url": url, "direct": {"ok": True}, "via_proxy": None},
        )

        # Feed newline JSON-RPC, notification, malformed JSON, and Content-Length framed messages.
        stream_in = b"".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "nl-1",
                        "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05"},
                    }
                ).encode("utf-8")
                + b"\n",
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
                + b"\n",
                b"{not-valid-json}\n",
                _frame_content_length({"jsonrpc": "2.0", "id": "cl-1", "method": "ping"}),
                _frame_content_length({"jsonrpc": "2.0", "id": "cl-2", "method": "tools/list"}),
            ]
        )
        stdin_bin = io.BytesIO(stream_in)
        stdout_bin = io.BytesIO()
        stderr_text = io.StringIO()

        server.serve_streams(stdin_bin, stdout_bin, stderr_text)

        raw_out = stdout_bin.getvalue()
        # First reply must be newline-delimited (no Content-Length header).
        self.assertFalse(raw_out.startswith(b"Content-Length:"))
        # Content-Length framed requests must receive Content-Length framed replies.
        self.assertIn(b"Content-Length:", raw_out)

        parsed = _parse_mixed_stream(raw_out)
        self.assertEqual(len(parsed), 4)
        self.assertEqual(parsed[0]["id"], "nl-1")
        self.assertEqual(parsed[1]["error"]["code"], -32700)
        self.assertEqual(parsed[2]["id"], "cl-1")
        self.assertEqual(parsed[2]["result"], {})
        self.assertEqual(parsed[3]["id"], "cl-2")
        self.assertEqual(len(parsed[3]["result"]["tools"]), 3)
        # Diagnostics/parse error logs must go strictly to stderr, never stdout.
        self.assertTrue(stderr_text.getvalue().strip())

    def test_mcp_calls_readonly_tools_and_redacts_credentials(self) -> None:
        from proxylens.mcp_server import McpServer

        calls: list[tuple[str, dict[str, Any]]] = []

        def fake_diagnose(**kwargs: Any) -> DiagnosticReport:
            calls.append(("diagnose", kwargs))
            return _make_cred_report("full")

        def fake_layers(**kwargs: Any) -> DiagnosticReport:
            calls.append(("layers", kwargs))
            return _make_cred_report("layers_fast")

        def fake_probe_url(url: str, **kwargs: Any) -> dict[str, Any]:
            calls.append(("probe_url", {"url": url, **kwargs}))
            return {
                "url": url,
                "proxy_used": "http://dave:proxysecret@127.0.0.1:7890",
                "direct": {"url": url, "ok": True, "error": None},
                "via_proxy": {
                    "url": url,
                    "ok": False,
                    "error": "connect failed via http://eve:errsecret@127.0.0.1:7890",
                },
            }

        server = McpServer(
            diagnose_fn=fake_diagnose,
            layers_fn=fake_layers,
            probe_url_fn=fake_probe_url,
        )

        diag_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "proxylens_diagnose",
                    "arguments": {
                        "proxy": "http://127.0.0.1:7890",
                        "targets": ["https://github.com"],
                        "direct_targets": ["https://www.baidu.com"],
                        "no_direct_baseline": True,
                    },
                },
            }
        )
        assert diag_resp is not None
        self.assertFalse(diag_resp["result"]["isError"])
        diag_text = diag_resp["result"]["content"][0]["text"]
        self.assertNotIn("supersecret", diag_text)
        self.assertNotIn("pacsecret", diag_text)
        self.assertNotIn("notesecret", diag_text)
        self.assertIn("***@127.0.0.1:7890", diag_text)
        diag_payload = json.loads(diag_text)
        self.assertEqual(diag_payload["meta"]["active_proxy"], "http://***@127.0.0.1:7890")
        self.assertEqual(calls[0][1]["proxy_override"], "http://127.0.0.1:7890")
        self.assertEqual(calls[0][1]["proxy_targets"], ["https://github.com"])
        self.assertEqual(calls[0][1]["direct_targets"], ["https://www.baidu.com"])
        self.assertTrue(calls[0][1]["no_direct_baseline"])

        layers_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "proxylens_check_layers", "arguments": {}},
            }
        )
        assert layers_resp is not None
        self.assertFalse(layers_resp["result"]["isError"])
        layers_text = layers_resp["result"]["content"][0]["text"]
        self.assertNotIn("supersecret", layers_text)
        self.assertEqual(json.loads(layers_text)["mode"], "layers_fast")

        probe_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "proxylens_probe_url",
                    "arguments": {
                        "url": "https://user:urlsecret@example.com/check",
                        "proxy": "http://127.0.0.1:7890",
                    },
                },
            }
        )
        assert probe_resp is not None
        self.assertFalse(probe_resp["result"]["isError"])
        probe_text = probe_resp["result"]["content"][0]["text"]
        self.assertNotIn("urlsecret", probe_text)
        self.assertNotIn("proxysecret", probe_text)
        self.assertNotIn("errsecret", probe_text)
        self.assertIn("***@example.com/check", probe_text)
        self.assertIn("***@127.0.0.1:7890", probe_text)

    def test_mcp_rejects_unknown_or_write_tool_calls(self) -> None:
        from proxylens.mcp_server import McpServer

        invoked = False

        def fail_if_called(**_: Any) -> DiagnosticReport:
            nonlocal invoked
            invoked = True
            return _make_cred_report("full")

        server = McpServer(
            diagnose_fn=fail_if_called,
            layers_fn=fail_if_called,
            probe_url_fn=lambda url, **_: fail_if_called(),
        )

        for req_id, tool_name in enumerate(
            ("proxylens_apply_fix", "proxylens_rollback", "unknown_tool"),
            start=20,
        ):
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": {"action_id": "flush_dns"}},
                }
            )
            assert resp is not None
            self.assertEqual(resp["id"], req_id)
            if "error" in resp:
                self.assertIn(resp["error"]["code"], (-32601, -32602))
            else:
                self.assertTrue(resp["result"]["isError"])
                self.assertIn("只读", resp["result"]["content"][0]["text"])

        # Missing required url or unexpected extra params must fail cleanly.
        missing_url = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {"name": "proxylens_probe_url", "arguments": {}},
            }
        )
        assert missing_url is not None
        self.assertTrue("error" in missing_url or missing_url["result"]["isError"])

        extra_arg = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {"name": "proxylens_check_layers", "arguments": {"apply": True}},
            }
        )
        assert extra_arg is not None
        self.assertTrue("error" in extra_arg or extra_arg["result"]["isError"])

        self.assertFalse(invoked)


if __name__ == "__main__":
    unittest.main()
