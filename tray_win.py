# -*- coding: utf-8 -*-
"""Windows 托盘外壳。

职责只有四件事：
  1. 在通知区域注册一个图标，鼠标悬停显示「网络监测工具 + web 地址」；
  2. 右键弹出只有「退出」的菜单（左键双击打开网页）；
  3. 用命名互斥量保证只有一个实例；
  4. 读写 HKCU\\...\\Run 实现开机自启（用 pythonw 启动，不出现控制台）。

除 pywin32 外不依赖其它第三方库。本模块只在 Windows 下启用，
非 Windows 平台导入后 AVAILABLE 为 False，调用入口会抛 RuntimeError，
由上层降级为普通前台模式。
"""
from __future__ import annotations

import os
import sys
import time
import webbrowser

AVAILABLE = False
try:                                    # 只有装了 pywin32 的 Windows 才会成功
    import win32api
    import win32con
    import win32event
    import win32gui
    AVAILABLE = True
except ImportError:                     # pragma: no cover - 非 Windows
    win32api = win32con = win32event = win32gui = None  # type: ignore

try:
    import winreg
except ImportError:                     # pragma: no cover - 非 Windows
    winreg = None  # type: ignore

# 常量直接用字面量，避免未安装 pywin32 时模块级引用 win32con 失败
WM_USER = 0x0400
WM_NULL = 0x0000
WM_DESTROY = 0x0002
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
MF_STRING = 0x0000
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x0002, 0x0080, 0x0100
WS_EX_TOOLWINDOW = 0x00000080
IMAGE_ICON = 1
LR_LOADFROMFILE, LR_DEFAULTSIZE = 0x0010, 0x0040
IDI_APPLICATION = 32512
ERROR_ALREADY_EXISTS = 183

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_KEY = "NetSentinel"
TRAY_MSG = WM_USER + 20
CMD_EXIT = 1001

ICON_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.ico")


def _pythonw() -> str:
    """返回用于自启的 pythonw.exe 路径。

    用 python.exe 启动会留一个控制台窗口，自启必须用 pythonw.exe。
    若同目录没有 pythonw.exe（精简发行版），退回当前解释器。
    """
    exe = sys.executable or ""
    if getattr(sys, "frozen", False):          # 若日后用 PyInstaller 打包
        return exe
    if os.path.basename(exe).lower() == "pythonw.exe":
        return exe
    cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return cand if os.path.isfile(cand) else exe


def autostart_command() -> str:
    """自启命令：有 guard.py 就交给守护进程，没有则直接拉主程序。"""
    base = os.path.dirname(os.path.abspath(__file__))
    guardf = os.path.join(base, "guard.py")
    if os.path.isfile(guardf):
        return '"%s" "%s"' % (_pythonw(), guardf)
    script = os.path.join(base, "app.py")
    return '"%s" "%s" --tray' % (_pythonw(), script)


def autostart_state() -> bool:
    """读取注册表，判断当前是否已设置自启。"""
    if winreg is None:
        return False
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ)
    except OSError:
        return False
    try:
        value, _ = winreg.QueryValueEx(key, APP_KEY)
        return bool(value)
    except OSError:
        return False
    finally:
        winreg.CloseKey(key)


def set_autostart(enabled: bool) -> dict:
    """写入或删除自启项，返回 {ok, enabled, command, error}。"""
    if winreg is None:
        return {"ok": False, "enabled": False, "command": "",
                "error": "仅 Windows 支持开机自启"}
    try:
        if enabled:
            cmd = autostart_command()
            if not os.path.isfile(_pythonw()):
                return {"ok": False, "enabled": False, "command": cmd,
                        "error": "未找到 pythonw.exe，无法静默启动"}
            key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                                     winreg.KEY_SET_VALUE)
            try:
                winreg.SetValueEx(key, APP_KEY, 0, winreg.REG_SZ, cmd)
            finally:
                winreg.CloseKey(key)
            return {"ok": autostart_state(), "enabled": True, "command": cmd, "error": ""}
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE)
        except OSError:
            return {"ok": True, "enabled": False, "command": "", "error": ""}
        try:
            try:
                winreg.DeleteValue(key, APP_KEY)
            except FileNotFoundError:
                pass
        finally:
            winreg.CloseKey(key)
        return {"ok": not autostart_state(), "enabled": False,
                "command": "", "error": ""}
    except OSError as e:
        return {"ok": False, "enabled": autostart_state(), "command": "",
                "error": "写入注册表失败：%s" % (e,)}


def single_instance(name: str = "NetSentinel.SingleInstance") -> object:
    """创建一个命名互斥量；已存在同名实例时返回 None。

    返回值需要由调用方持有到进程结束（持有即生效）。
    """
    if not AVAILABLE:
        raise RuntimeError("托盘仅在 Windows 下可用")
    handle = win32event.CreateMutex(None, False, name)
    err = win32api.GetLastError()
    if err == ERROR_ALREADY_EXISTS:
        win32api.CloseHandle(handle)
        return None
    return handle


class Tray:
    """托盘图标 + 消息循环。

    tip  : 鼠标悬停显示的文本（名称 + 地址）
    url  : 左键双击打开
    on_exit : 退出前的回调，用来停止探测、落盘
    """

    def __init__(self, tip: str, url: str, on_exit=None, icon_path: str = ICON_FILE):
        if not AVAILABLE:
            raise RuntimeError("托盘仅在 Windows 下可用")
        self.tip = (tip or "网络监测工具")[:120]
        self.url = url
        self.on_exit = on_exit
        self.icon_path = icon_path
        self.hwnd = 0
        self._hicon = None
        self._class_atom = 0
        self._wc = None          # 必须持有 WNDCLASS，否则回调被 GC 后消息循环崩溃
        self._nid = None
        self._quitting = False

    # ---------------- 内部 ----------------
    def _install_icon(self) -> None:
        flags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid = (self.hwnd, 0, flags, TRAY_MSG, self._hicon, self.tip)
        for _ in range(3):                  # 资源管理器刚启动时可能还没准备好
            if win32gui.Shell_NotifyIcon(NIM_ADD, nid):
                self._nid = nid
                return
            time.sleep(0.4)
        self._nid = None

    def _show_menu(self) -> None:
        cmd = 0
        menu = win32gui.CreatePopupMenu()
        try:
            win32gui.AppendMenu(menu, MF_STRING, CMD_EXIT, "退出")
            x, y = win32gui.GetCursorPos()
            # 这两句是必须的：不置前台，点菜单外面菜单不会消失
            win32gui.SetForegroundWindow(self.hwnd)
            cmd = win32gui.TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                x, y, 0, self.hwnd, None)
            win32gui.PostMessage(self.hwnd, WM_NULL, 0, 0)
        finally:
            win32gui.DestroyMenu(menu)
        if cmd == CMD_EXIT:
            self.quit()

    def _open_url(self) -> None:
        try:
            webbrowser.open(self.url)
        except Exception:
            pass

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == TRAY_MSG:
                if lparam == WM_RBUTTONUP:
                    self._show_menu()
                elif lparam == WM_LBUTTONDBLCLK:
                    self._open_url()
                return 0
            if msg == WM_DESTROY:
                win32gui.PostQuitMessage(0)
                return 0
        except Exception:
            pass                            # 绝不让异常穿透到消息循环
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def quit(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        try:
            if self._nid:
                win32gui.Shell_NotifyIcon(NIM_DELETE, self._nid)
        except Exception:
            pass
        if self.on_exit:
            try:
                self.on_exit()
            except Exception:
                pass
        try:
            win32gui.DestroyWindow(self.hwnd)
        except Exception:
            win32gui.PostQuitMessage(0)

    # ---------------- 对外 ----------------
    def run(self) -> None:
        """注册图标并进入消息循环，直到用户选择「退出」。"""
        hinst = win32api.GetModuleHandle(None)
        class_name = "NetSentinelTrayWnd"
        wc = win32gui.WNDCLASS()
        wc.hInstance = hinst
        wc.lpszClassName = class_name
        wc.lpfnWndProc = self._wnd_proc
        wc.hCursor = win32gui.LoadCursor(0, 32512)   # IDC_ARROW
        wc.hbrBackground = 5                         # COLOR_WINDOW
        self._wc = wc
        try:
            self._class_atom = win32gui.RegisterClass(wc)
        except Exception:
            self._class_atom = class_name           # 类已注册过，直接复用名字

        self.hwnd = win32gui.CreateWindowEx(
            WS_EX_TOOLWINDOW, self._class_atom, "NetSentinel", 0,
            0, 0, 0, 0, 0, 0, hinst, None)
        if not self.hwnd:
            raise RuntimeError("创建托盘窗口失败")

        try:
            self._hicon = win32gui.LoadImage(
                0, self.icon_path, IMAGE_ICON, 0, 0,
                LR_LOADFROMFILE | LR_DEFAULTSIZE)
        except Exception:
            self._hicon = None
        if not self._hicon:
            self._hicon = win32gui.LoadIcon(0, IDI_APPLICATION)

        self._install_icon()
        win32gui.PumpMessages()

        # 循环结束后的收尾（防止通过其它方式退出时残留图标）
        try:
            if self._nid:
                win32gui.Shell_NotifyIcon(NIM_DELETE, self._nid)
        except Exception:
            pass


def update_tip(tray: Tray, tip: str) -> None:
    """运行期修改悬停文本（例如端口顺延后地址变化）。"""
    try:
        tray.tip = tip[:120]
        nid = (tray.hwnd, 0, NIF_TIP, TRAY_MSG, tray._hicon, tray.tip)
        win32gui.Shell_NotifyIcon(NIM_MODIFY, nid)
    except Exception:
        pass
