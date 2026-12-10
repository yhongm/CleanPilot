"""Zero-dependency generator for the CleanPilot icon (PNG + multi-size ICO).

Draws a rounded blue/violet tile with a white shield and a blue check mark,
then writes an anti-aliased PNG and a Windows ICO containing six sizes.
Run with: python assets/gen_icon.py
"""

import math
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).parent


def lerp(a, b, t):
    return a + (b - a) * t


def in_round_rect(x, y, w, h, r):
    if x < 0 or y < 0 or x >= w or y >= h:
        return False
    cx = min(max(x, r), w - r)
    cy = min(max(y, r), h - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def in_poly(x, y, poly):
    inside = False
    j = len(poly) - 1
    for i in range(len(poly)):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def dist_seg(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    length2 = dx * dx + dy * dy
    if length2 == 0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length2))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


SHIELD = [
    (0.50, 0.13),
    (0.80, 0.24),
    (0.80, 0.51),
    (0.50, 0.86),
    (0.20, 0.51),
    (0.20, 0.24),
]
CHECK = [((0.33, 0.50), (0.46, 0.64)), ((0.46, 0.64), (0.71, 0.37))]


def render(size, ss=2):
    n = size * ss
    buf = bytearray(n * n * 4)
    for y in range(n):
        for x in range(n):
            u, v = (x + 0.5) / n, (y + 0.5) / n
            t = max(0.0, min(1.0, (u * 0.6 + v * 0.8) / 1.4))
            r, g, b = int(lerp(26, 92, t)), int(lerp(58, 50, t)), int(lerp(107, 178, t))
            glow = max(0.0, 1.0 - math.hypot(u - 0.34, v - 0.26) * 1.9) ** 2
            r = min(255, r + int(glow * 22))
            g = min(255, g + int(glow * 64))
            b = min(255, b + int(glow * 78))
            alpha = 0
            if in_round_rect(x / ss, y / ss, size, size, size * 0.22):
                alpha = 255
                if in_poly(u, v, SHIELD):
                    r, g, b = (225, 234, 247) if v > 0.62 else (247, 250, 255)
                for (a1, b1), (a2, b2) in CHECK:
                    if dist_seg(u, v, a1, b1, a2, b2) < 0.018:
                        r, g, b = 38, 82, 166
            i = (y * n + x) * 4
            buf[i], buf[i + 1], buf[i + 2], buf[i + 3] = r, g, b, alpha

    out = bytearray(size * size * 4)
    for y in range(size):
        for x in range(size):
            acc = [0, 0, 0, 0]
            for dy in range(ss):
                for dx in range(ss):
                    i = ((y * ss + dy) * n + (x * ss + dx)) * 4
                    for c in range(4):
                        acc[c] += buf[i + c]
            k = (y * size + x) * 4
            for c in range(4):
                out[k + c] = acc[c] // (ss * ss)
    return bytes(out)


def png_bytes(size, pixels):
    raw = b"".join(b"\x00" + pixels[y * size * 4 : (y + 1) * size * 4] for y in range(size))

    def chunk(tag, data):
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def ico_bytes(items):
    out = struct.pack("<HHH", 0, 1, len(items))
    offset = 6 + 16 * len(items)
    for size, data in items:
        encoded = 0 if size >= 256 else size
        out += struct.pack("<BBBBHHII", encoded, encoded, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for _, data in items:
        out += data
    return out


def main():
    sizes = [16, 32, 48, 64, 128, 256]
    items = []
    for size in sizes:
        data = png_bytes(size, render(size))
        items.append((size, data))
        if size == 256:
            (OUT / "icon.png").write_bytes(data)
    (OUT / "icon.ico").write_bytes(ico_bytes(items))
    print("wrote", OUT / "icon.png", "and", OUT / "icon.ico")


if __name__ == "__main__":
    main()
