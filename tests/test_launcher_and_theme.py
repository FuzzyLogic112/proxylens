from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

from proxylens.launcher import (
    main as launcher_main,
    open_desktop_window,
    should_delegate_to_cli,
)
from proxylens.web import create_web_server
from proxylens.web_assets import render_web_ui
from tests.test_report_and_web import FakeWebAdapter, _make_sample_report


def _load_make_icon_module():
    path = Path(__file__).resolve().parent.parent / "packaging" / "make_icon.py"
    spec = importlib.util.spec_from_file_location("proxylens_make_icon", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LauncherAndThemeTests(unittest.TestCase):
    def test_ice_mist_ui_exposes_all_six_themes_and_zero_innerhtml(self) -> None:
        doc = render_web_ui("tok-test-123")
        for theme_id in (
            "ice-mist",
            "titanium-silver",
            "alpine-mist",
            "porcelain-amber",
            "midnight-frost",
            "obsidian-indigo",
        ):
            self.assertIn(theme_id, doc)
        self.assertIn("主题工坊", doc)
        self.assertIn("frost-backdrop", doc)
        self.assertNotIn("innerHTML", doc)
        self.assertNotIn("outerHTML", doc)

    def test_pure_stdlib_icon_generator_writes_valid_png_and_ico(self) -> None:
        make_icon = _load_make_icon_module()
        png32 = make_icon.render_icon_png(32)
        self.assertTrue(png32.startswith(b"\x89PNG\r\n\x1a\n"))
        ico = make_icon.build_ico_bytes((16, 32))
        reserved, kind, count = struct.unpack("<HHH", ico[:6])
        self.assertEqual((reserved, kind, count), (0, 1, 2))
        with tempfile.TemporaryDirectory() as tmp:
            out = make_icon.generate_app_icon(Path(tmp) / "app.ico")
            self.assertTrue(out.is_file())
            self.assertTrue(out.with_suffix(".png").is_file())
            self.assertGreater(out.stat().st_size, 1000)

    def test_launcher_cli_passthrough_and_desktop_window_mode(self) -> None:
        self.assertTrue(should_delegate_to_cli(["check", "--json"]))
        self.assertTrue(should_delegate_to_cli(["mcp"]))
        self.assertFalse(should_delegate_to_cli([]))
        self.assertFalse(should_delegate_to_cli(["--headless-check"]))

        launched: list[list[str]] = []

        def fake_popen(cmd, **_kw):
            launched.append(list(cmd))
            return None

        mode = open_desktop_window(
            "http://127.0.0.1:8765",
            prefer_app_mode=True,
            browser_finder=lambda: r"C:\Fake\msedge.exe",
            popen_fn=fake_popen,
            webbrowser_open=lambda _u: self.fail("should not fallback when Edge succeeds"),
        )
        self.assertEqual(mode, "app_window")
        self.assertEqual(launched[0][0], r"C:\Fake\msedge.exe")
        self.assertEqual(launched[0][1], "--app=http://127.0.0.1:8765")

        opened_urls: list[str] = []
        mode_fb = open_desktop_window(
            "http://127.0.0.1:8765",
            prefer_app_mode=True,
            browser_finder=lambda: None,
            webbrowser_open=lambda u: opened_urls.append(u),
        )
        self.assertEqual(mode_fb, "browser")
        self.assertEqual(opened_urls, ["http://127.0.0.1:8765"])

    def test_launcher_headless_check_writes_valid_json_and_stops_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            check_file = tmp_path / "check.json"

            def factory(port: int = 0, snapshot_dir: Path | None = None):
                return create_web_server(
                    port=port,
                    adapter=FakeWebAdapter(),
                    snapshot_dir=snapshot_dir or tmp_path,
                    diagnose_fn=lambda **_kw: _make_sample_report(with_sensitive=False),
                )

            rc = launcher_main(
                ["--headless-check", "--check-file", str(check_file), "--snapshot-dir", str(tmp_path)],
                server_factory=factory,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(check_file.is_file())
            payload = json.loads(check_file.read_text(encoding="utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["ui_status"], 200)
            self.assertEqual(payload["snapshots_status"], 200)


if __name__ == "__main__":
    unittest.main()
