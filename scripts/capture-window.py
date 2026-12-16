"""抓取智净 CleanPilot 窗口为 PNG（PrintWindow，失败则屏幕矩形回退）。"""

from __future__ import annotations

import os
import sys
import time
from ctypes import windll

import win32con
import win32gui
import win32ui
from PIL import Image, ImageGrab

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "docs", "images")


def find_hwnd() -> int | None:
    found: list[int] = []

    def enum(hwnd: int, _: object) -> None:
        title = win32gui.GetWindowText(hwnd) or ""
        if win32gui.IsWindowVisible(hwnd) and "CleanPilot" in title:
            found.append(hwnd)

    win32gui.EnumWindows(enum, None)
    return found[0] if found else None


def capture(path: str, w: int = 1280, h: int = 800) -> None:
    hwnd = find_hwnd()
    if not hwnd:
        raise SystemExit("找不到 CleanPilot 窗口")

    win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
    win32gui.MoveWindow(hwnd, 40, 40, w, h, True)
    try:
        win32gui.SetForegroundWindow(hwnd)
    except Exception:
        pass
    time.sleep(0.7)

    left, top, right, bottom = win32gui.GetWindowRect(hwnd)
    width, height = max(1, right - left), max(1, bottom - top)

    hwnd_dc = win32gui.GetWindowDC(hwnd)
    mfc_dc = win32ui.CreateDCFromHandle(hwnd_dc)
    save_dc = mfc_dc.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(mfc_dc, width, height)
    save_dc.SelectObject(bmp)
    result = windll.user32.PrintWindow(hwnd, save_dc.GetSafeHdc(), 2)
    bmpinfo = bmp.GetInfo()
    bmpstr = bmp.GetBitmapBits(True)
    img = Image.frombuffer(
        "RGB",
        (bmpinfo["bmWidth"], bmpinfo["bmHeight"]),
        bmpstr,
        "raw",
        "BGRX",
        0,
        1,
    )
    win32gui.DeleteObject(bmp.GetHandle())
    save_dc.DeleteDC()
    mfc_dc.DeleteDC()
    win32gui.ReleaseDC(hwnd, hwnd_dc)

    if result != 1 or img.convert("L").getextrema() == (0, 0):
        img = ImageGrab.grab(bbox=(left, top, right, bottom))

    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path, "PNG", optimize=True)
    print(f"saved {path} bytes={os.path.getsize(path)} printwindow={result}")


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "dashboard.png"
    capture(os.path.join(OUT, name))
