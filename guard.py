#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetSentinel 守护进程（Windows 后台运行时用）

作用：拉起 app.py，并盯着它。进程异常退出（崩溃、被杀、内存溢出）就自动重启，
      用户从托盘选「退出」时正常退出（退出码 0），守护进程随之结束，不会复活。

为什么需要它：Win7 没有 systemd，没有人替我们看着进程。监控程序自己静默死掉
比任何故障都危险 —— 没有告警，也不会有人知道「已经没有告警了」。

用法：
    pythonw guard.py            # 静默守护（启动脚本 / 开机自启用这个）
    python  guard.py --once     # 只拉一次，不重启（排障用）

日志：data/guard.log（滚动保留，最多 256KB）
状态：data/guard.json（重启次数、本次启动时间，页面会读取显示）
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("NS_DATA_DIR", os.path.join(BASE_DIR, "data"))
APP = os.path.join(BASE_DIR, "app.py")
LOG = os.path.join(DATA_DIR, "guard.log")
STATE = os.path.join(DATA_DIR, "guard.json")
MAX_LOG = 256 * 1024

# 连续快速崩溃（活不过 20 秒）时的退避阶梯，避免疯狂重启拖垮机器
BACKOFF = [5, 15, 30, 60]


def _no_window() -> int:
    return 0x08000000 if os.name == "nt" else 0        # CREATE_NO_WINDOW


def log(msg: str) -> None:
    line = "%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        if os.path.exists(LOG) and os.path.getsize(LOG) > MAX_LOG:
            with open(LOG, "r", encoding="utf-8", errors="replace") as f:
                keep = f.readlines()[-400:]
            with open(LOG, "w", encoding="utf-8") as f:
                f.writelines(keep)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:                                  # noqa: BLE001
        pass


def write_state(**kw) -> None:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        old = {}
        if os.path.exists(STATE):
            try:
                with open(STATE, "r", encoding="utf-8") as f:
                    old = json.load(f)
            except Exception:                          # noqa: BLE001
                old = {}
        old.update(kw)
        tmp = STATE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(old, f, ensure_ascii=False)
        os.replace(tmp, STATE)
    except Exception:                                  # noqa: BLE001
        pass


def python_exe() -> str:
    """优先用 pythonw：没有控制台窗口，符合「启动后什么都不弹」的要求。"""
    if os.name == "nt":
        cand = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if os.path.exists(cand):
            return cand
    return sys.executable


def main() -> int:
    args = [a for a in sys.argv[1:]]
    once = "--once" in args
    args = [a for a in args if a != "--once"]
    if "--console" in args or "-h" in args or "--help" in args:
        # 调试模式不静默，直接把控制权交给 app.py
        return subprocess.call([sys.executable, APP] + args)

    if not os.path.exists(APP):
        log("找不到 app.py：%s" % APP)
        return 2

    exe = python_exe()
    cmd = [exe, APP] + (args or ["--tray"])
    restarts = 0
    log("守护启动：%s" % " ".join(cmd))
    write_state(pid=os.getpid(), started_at=time.time(), restarts=0, last_restart=0)

    while True:
        t0 = time.time()
        try:
            proc = subprocess.Popen(cmd, cwd=BASE_DIR, creationflags=_no_window(),
                                    stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:                          # noqa: BLE001
            log("启动失败：%s，10 秒后重试" % e)
            time.sleep(10)
            continue
        write_state(child_pid=proc.pid)
        try:
            code = proc.wait()
        except KeyboardInterrupt:
            log("收到中断，结束子进程")
            try:
                proc.terminate()
            except Exception:                           # noqa: BLE001
                pass
            return 0

        lived = time.time() - t0
        if code == 0:
            log("子进程正常退出（用户主动退出或已有实例在运行），守护结束")
            write_state(child_pid=None)
            return 0
        if once:
            log("子进程退出码 %s，--once 模式不再重启" % code)
            return code or 1

        restarts += 1
        wait = BACKOFF[min(restarts - 1, len(BACKOFF) - 1)] if lived < 20 else 3
        log("子进程异常退出（退出码 %s，存活 %.0f 秒），%d 秒后第 %d 次重启"
            % (code, lived, wait, restarts))
        write_state(restarts=restarts, last_restart=time.time(), last_code=code)
        time.sleep(wait)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
