"""抓取 README 用截图：启动后的概览 + 扫描完成后的垃圾清理列表。

用法：先启动 CleanPilot.exe，再执行
  python scripts/click-capture.py
"""

from __future__ import annotations

import importlib.util
import os
import time

import win32api
import win32con
import win32gui

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "docs", "images")
# 1280×800 窗口内「开始扫描」按钮中心（由 dashboard.png 像素探测）
SCAN_BTN = (1195, 77)


def load_capture():
    path = os.path.join(os.path.dirname(__file__), "capture-window.py")
    spec = importlib.util.spec_from_file_location("cap", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def click_client(hwnd: int, x: int, y: int) -> None:
    left, top, _, _ = win32gui.GetWindowRect(hwnd)
    sx, sy = left + x, top + y
    try:
        win32gui.SetForegroundWindow(hwnd)
    except Exception:
        pass
    time.sleep(0.15)
    win32api.SetCursorPos((sx, sy))
    win32api.mouse_event(win32con.MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
    time.sleep(0.05)
    win32api.mouse_event(win32con.MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)


def main() -> None:
    mod = load_capture()
    os.makedirs(OUT, exist_ok=True)
    hwnd = mod.find_hwnd()
    if not hwnd:
        raise SystemExit("找不到窗口")

    win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
    win32gui.MoveWindow(hwnd, 40, 40, 1280, 800, True)
    time.sleep(0.8)

    mod.capture(os.path.join(OUT, "dashboard.png"), 1280, 800)
    print("captured dashboard")

    click_client(hwnd, *SCAN_BTN)
    print("started scan, waiting…")
    time.sleep(55)

    mod.capture(os.path.join(OUT, "results.png"), 1280, 800)
    print("captured results")


if __name__ == "__main__":
    main()
