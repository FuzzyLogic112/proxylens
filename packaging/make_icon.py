"""Pure Python stdlib multi-resolution icon generator for ProxyLens (zero dependencies).

Generates ``packaging/app.ico`` (multi-size PNG-in-ICO: 16/24/32/48/64/128/256)
and ``packaging/app.png`` (256x256) in the Apple Ice-Mist sapphire squircle style.
"""

from __future__ import annotations

import math
from pathlib import Path
import struct
import zlib

_SIZES: tuple[int, ...] = (16, 24, 32, 48, 64, 128, 256)


def _clamp_byte(val: float) -> int:
    return max(0, min(255, int(round(val))))


def _blend(dst: tuple[int, int, int, int], src: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    sa = src[3] / 255.0
    if sa <= 0.0:
        return dst
    if sa >= 1.0:
        return src
    da = dst[3] / 255.0
    out_a = sa + da * (1.0 - sa)
    if out_a <= 0.0:
        return (0, 0, 0, 0)
    r = (src[0] * sa + dst[0] * da * (1.0 - sa)) / out_a
    g = (src[1] * sa + dst[1] * da * (1.0 - sa)) / out_a
    b = (src[2] * sa + dst[2] * da * (1.0 - sa)) / out_a
    return (_clamp_byte(r), _clamp_byte(g), _clamp_byte(b), _clamp_byte(out_a * 255.0))


def _rounded_rect_sdf(px: float, py: float, cx: float, cy: float, half_w: float, half_h: float, r: float) -> float:
    dx = abs(px - cx) - (half_w - r)
    dy = abs(py - cy) - (half_h - r)
    out = math.hypot(max(dx, 0.0), max(dy, 0.0))
    inside = min(max(dx, dy), 0.0)
    return out + inside - r


def _segment_dist(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    vx = x2 - x1
    vy = y2 - y1
    wx = px - x1
    wy = py - y1
    len2 = vx * vx + vy * vy
    if len2 <= 1e-9:
        return math.hypot(wx, wy)
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / len2))
    return math.hypot(px - (x1 + t * vx), py - (y1 + t * vy))


def _coverage(sdf: float, aa: float) -> float:
    if sdf <= -aa:
        return 1.0
    if sdf >= aa:
        return 0.0
    return 0.5 - sdf / (2.0 * aa)


def _encode_png(width: int, height: int, rgba_rows: list[bytes]) -> bytes:
    raw = b"".join(b"\x00" + row for row in rgba_rows)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, level=9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def render_icon_png(size: int) -> bytes:
    """Render an anti-aliased RGBA PNG of the ProxyLens sapphire lens mark."""
    aa = 1.25 / size
    rows: list[bytes] = []
    # Normalized coordinates in [0, 1]
    lens_cx, lens_cy, lens_r = 0.455, 0.455, 0.235
    ring_half = 0.044
    handle_r = 0.046
    check_r = 0.036

    for y in range(size):
        ny = (y + 0.5) / size
        row = bytearray(size * 4)
        for x in range(size):
            nx = (x + 0.5) / size
            pix = (0, 0, 0, 0)

            # 1. Sapphire squircle base with subtle top-to-bottom optical gradient
            d_box = _rounded_rect_sdf(nx, ny, 0.5, 0.5, 0.455, 0.455, 0.225)
            cov_box = _coverage(d_box, aa)
            if cov_box > 0.0:
                grad = max(0.0, min(1.0, (ny - 0.05) / 0.90))
                r = int(round(12 * (1.0 - grad) + 0 * grad))
                g = int(round(136 * (1.0 - grad) + 94 * grad))
                b = int(round(245 * (1.0 - grad) + 206 * grad))
                pix = (r, g, b, _clamp_byte(cov_box * 255.0))

                # Subtle inner optical highlight rim
                d_rim = abs(_rounded_rect_sdf(nx, ny, 0.5, 0.5, 0.435, 0.435, 0.205)) - 0.011
                cov_rim = _coverage(d_rim, aa) * (1.0 - 0.55 * grad)
                if cov_rim > 0.0:
                    pix = _blend(pix, (205, 232, 255, _clamp_byte(cov_rim * 120.0)))

            # 2. White magnifying lens ring
            d_ring = abs(math.hypot(nx - lens_cx, ny - lens_cy) - lens_r) - ring_half
            cov_ring = _coverage(d_ring, aa)
            if cov_ring > 0.0:
                pix = _blend(pix, (255, 255, 255, _clamp_byte(cov_ring * 248.0)))

            # 3. White lens handle (bottom-right diagonal)
            d_handle = _segment_dist(nx, ny, 0.625, 0.625, 0.775, 0.775) - handle_r
            cov_handle = _coverage(d_handle, aa)
            if cov_handle > 0.0:
                pix = _blend(pix, (255, 255, 255, _clamp_byte(cov_handle * 248.0)))

            # 4. Crisp checkmark inside lens (representing healthy proxy verification)
            d_chk1 = _segment_dist(nx, ny, 0.355, 0.465, 0.430, 0.540) - check_r
            d_chk2 = _segment_dist(nx, ny, 0.430, 0.540, 0.565, 0.385) - check_r
            cov_chk = _coverage(min(d_chk1, d_chk2), aa)
            if cov_chk > 0.0:
                pix = _blend(pix, (255, 255, 255, _clamp_byte(cov_chk * 250.0)))

            off = x * 4
            row[off] = pix[0]
            row[off + 1] = pix[1]
            row[off + 2] = pix[2]
            row[off + 3] = pix[3]
        rows.append(bytes(row))
    return _encode_png(size, size, rows)


def build_ico_bytes(sizes: tuple[int, ...] = _SIZES) -> bytes:
    """Pack multiple PNG frames into a standard Windows ICO container."""
    frames: list[tuple[int, bytes]] = [(sz, render_icon_png(sz)) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(frames))
    entries = bytearray()
    offset = 6 + 16 * len(frames)
    payloads = bytearray()
    for sz, png in frames:
        dim = 0 if sz >= 256 else sz
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
        payloads += png
    return header + bytes(entries) + bytes(payloads)


def generate_app_icon(out_path: Path) -> Path:
    """Write ``app.ico`` and sibling ``app.png`` (256x256) using stdlib only."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ico_bytes = build_ico_bytes()
    out_path.write_bytes(ico_bytes)
    png_path = out_path.with_suffix(".png")
    png_path.write_bytes(render_icon_png(256))
    return out_path


if __name__ == "__main__":
    target = generate_app_icon(Path(__file__).resolve().parent / "app.ico")
    print(f"Generated icons in: {target.parent} ({target.stat().st_size} bytes)")
