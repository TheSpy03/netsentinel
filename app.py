#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetSentinel · 内网连通性监测（类似 Downdetector 的自建版本）

单文件 Flask 应用：
  · 定时并发探测 IP / 域名 / HTTP 服务（ICMP / TCP / HTTP(S) 三种方式）
  · 网页顶部汇总健康简报（正常 / 缓慢 / 异常）
  · 故障时给出「可能原因 + 解决方法 + 排查命令」
  · 支持添加、删除、启用/暂停、拖动排序

运行：  python3 app.py --host 0.0.0.0 --port 8000
依赖：  Flask（pip install flask）
"""
from __future__ import annotations

import argparse
import atexit
import base64
import copy
import errno
import gzip
import hashlib
import hmac
import http.client
import io
import json
import locale
import os
import queue
import random
import re
import secrets
import smtplib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid
from collections import deque
from datetime import datetime, timedelta
from email.message import EmailMessage
from urllib.parse import quote, unquote, urlsplit

from flask import Flask, Response, jsonify, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_VERSION = "1.2.0"          # 与打包文件名、README 顶部保持一致
DATA_DIR = os.environ.get("NS_DATA_DIR", os.path.join(BASE_DIR, "data"))
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
INDEX_PATH = os.path.join(BASE_DIR, "web", "index.html")

NOTIFY_DEFAULTS = {
    "enabled": False,
    "channels": ["feishu"],          # feishu / email，可同时启用
    "min_failures": 2,               # 连续失败多少次才告警（防抖动）
    "cooldown_min": 10,              # 同一目标同类告警的冷却时间（分钟）
    "notify_warn": True,             # 「缓慢」是否也通知
    "notify_recovery": True,         # 恢复后是否通知
    "converge": True,                # 多项同时故障时合并成一条通知（告警收敛）
    "converge_window": 45,           # 收敛统计窗口（秒）
    "converge_min": 3,               # 窗口内达到几项才合并
    "feishu": {
        "app_id": "",
        "app_secret": "",
        "receive_id_type": "email",   # email / open_id / user_id / union_id / chat_id
        "receivers": "",              # 多个用逗号或换行分隔
        "domain": "feishu.cn",        # 国内 feishu.cn；国际版 larksuite.com
        "proxy": "",                  # 仅飞书走代理，如 http://proxy.corp.local:8080
    },
    "email": {
        "host": "",
        "port": 465,
        "ssl": True,
        "starttls": False,
        "username": "",               # SMTP 认证账号
        "password": "",               # 授权码 / API Key
        "sender": "",                 # 发件地址（可与认证账号不同，适合单向发信服务）
        "receivers": "",              # 多个用逗号或换行分隔
    },
}

SECURITY_DEFAULTS = {
    # 访问控制：启用后所有页面与接口都需要 HTTP Basic 认证
    "auth": {
        "enabled": False,
        "username": "admin",
        "password_hash": "",          # pbkdf2$迭代$盐$摘要，永不回传
        "realm": "NetSentinel",
        "protect_healthz": False,     # /healthz 默认放行，方便外部探活
    },
    # 接口限流：防止被刷、被爆破、被当成代理跳板
    "rate_limit": {
        "enabled": True,
        "read_per_min": 240,          # 每 IP 每分钟读接口上限（页面 5 秒轮询，够用）
        "write_per_min": 40,          # 每 IP 每分钟写接口上限
        "notify_per_min": 5,          # 测试发信/测试代理 每分钟上限
        "ban_after": 12,              # 认证连续失败多少次后临时封禁
        "ban_minutes": 10,
    },
    "block_metadata": True,           # 禁止监控云主机元数据地址（169.254.169.254 等）
}

APP_DEFAULTS = {
    "autostart": False,      # Windows 开机自启（写 HKCU\...\Run，用 pythonw 静默启动）
    "log_keep_days": 7,      # 日志保留天数，超期自动清空
    "log_max_kb": 2048,      # 单个日志文件上限（KB），超过后滚动到 .1
    "log_items": 800,        # 内存中保留、页面可见的最近条数
    "history_days": 90,      # 按天聚合的可用率历史保留天数（详情页 7/30 天趋势）
    "config_backup": 5,      # 配置每次保存前保留几份备份（config.json.bak1..N）
    "guard": True,           # Windows 下由 guard.py 守护，进程异常退出后自动重启
}

DEFAULT_SETTINGS = {
    "interval": 240,       # 兼容旧配置；新逻辑以 probe.target_refresh 为准
    "timeout": 3.0,        # 单次探测超时（秒）：短超时可避免慢目标长期占用并发名额
    "slow_ms": 1500,       # 超过该延迟视为「降级」
    "history_len": 60,     # 保留最近多少次检测结果（用于条形图）
    "verify_tls": False,   # 是否校验证书（内网自签名证书较多，默认关闭）
    # 实时性与内网负载：这是本版本的核心
    "probe": {
        "target_refresh": 120,    # 每个目标的期望刷新周期（秒）；实际值受下方预算约束
        "max_concurrency": 2,     # 同时进行的探测数硬上限
        "max_qps": 2.0,           # 全局限速：每秒最多发起多少次探测
        "confirm_gap": 3,         # 首次失败/成功后，多久复测一次以确认
        "confirm_need": 2,        # 连续失败几次判定为真实故障
        "recover_need": 2,        # 连续成功几次判定为已恢复
        "down_interval": 30,      # 故障期间的跟踪间隔（秒），随故障时长指数退避
        "down_backoff_max": 180,  # 故障跟踪间隔的上限（秒）
        "http_method": "head",    # head 更省流量；服务不支持 HEAD 时自动回退 GET
        "degrade_ratio": 3.0,     # 延迟超过健康基线的多少倍判定为「降级」
        "degrade_min_ms": 800,    # 降级判定的绝对下限，避免低延迟服务被误判
    },
    "notify": NOTIFY_DEFAULTS,
    "security": SECURITY_DEFAULTS,
    "app": APP_DEFAULTS,
    # 计划维护：窗口内照常探测但不告警、不计入可用率
    "maintenance": {
        "all_until": 0,      # 全局维护结束时间戳（0 = 未开启）
        "groups": {},        # {分组名: 结束时间戳}
        "note": "",          # 维护原因，显示在页面顶部
    },
    # 只读状态页（对内公示 / 大屏），默认关闭
    "status_page": {
        "enabled": False,
        "token": "",         # 留空表示内网免密访问；填了则需 /status?key=xxx
        "show_address": True,
    },
    # 指标导出（Prometheus 文本格式 / JSON），token 为空表示沿用访问控制
    "metrics": {"token": ""},
    # 分组定义：{分组名: {"note": 备注, "color": #rrggbb}}
    # 目标上的 group 字段仍是权威来源，这里只补充分组的说明与配色，
    # 所以老配置即使没有这一项也完全正常（分组名照旧从目标上取）。
    "group_defs": {},
}

# 首次运行时写入的示例目标，用户可在页面上直接删除或修改
SEED_TARGETS = [
    {"name": "内网门户", "address": "http://portal.corp.local", "type": "auto",
     "note": "示例：HTTP 探测，可看到状态码与响应时间"},
    {"name": "OA 系统", "address": "10.10.20.31:8080", "type": "auto",
     "note": "示例：host:port，只做 TCP 端口连通性探测"},
    {"name": "核心网关", "address": "192.168.1.1", "type": "auto",
     "note": "示例：只填 IP，做 ICMP 可达性探测"},
    {"name": "测试环境 API", "address": "http://10.10.30.15:8080/healthz", "type": "auto",
     "note": "示例：带路径的健康检查接口"},
]

UA = "NetSentinel/1.0 (Intranet Connectivity Monitor)"


def deep_merge(base: dict, extra: dict) -> dict:
    """递归合并配置，保证老配置文件升级后自动补齐新增字段。"""
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            deep_merge(base[k], v)
        else:
            base[k] = v
    return base


def split_list(text: str) -> list[str]:
    """把「逗号 / 分号 / 换行」分隔的列表拆开并去重。"""
    parts = re.split(r"[,，;；\s]+", text or "")
    out, seen = [], set()
    for p in parts:
        p = p.strip()
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def atomic_replace(tmp: str, dst: str, tries: int = 6) -> None:
    """原子替换，Windows 上容忍杀毒/索引服务短暂占用文件。

    Linux 的 rename 是原子的，几乎不会失败；Windows 的 MoveFileEx 在目标文件
    被杀毒软件扫描、资源管理器预览占用时会抛 PermissionError，稍等重试即可。
    """
    for i in range(tries):
        try:
            os.replace(tmp, dst)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.05 * (i + 1))


# --------------------------------------------------------------------------- #
# 日志：内存环形缓冲（页面查看）+ 按大小滚动的文件
# --------------------------------------------------------------------------- #
class LogStore:
    """轻量日志存储。

    刻意不接 logging 模块：pythonw 下没有控制台，任何 handler 异常都会
    影响主功能；这里所有写操作都吞掉 OSError，日志永远不能把程序拖垮。
    内存只留最近 N 条供页面查看，文件按大小滚动、按天数清理，磁盘占用有上限。
    """

    _SECRET = re.compile(
        r"(?i)\b(password|passwd|pwd|secret|token|authorization|app_secret)\b"
        r"(\s*[:=]\s*)([^\s,;\"'}]+)")

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.items = deque(maxlen=800)
        self.total = 0
        self.keep_days = int(APP_DEFAULTS["log_keep_days"])
        self.max_bytes = int(APP_DEFAULTS["log_max_kb"]) * 1024
        self._writes = 0
        self._started = False

    def configure(self, keep_days=None, max_kb=None, max_items=None) -> None:
        with self.lock:
            if keep_days:
                self.keep_days = max(1, min(90, int(keep_days)))
            if max_kb:
                self.max_bytes = max(64, min(10240, int(max_kb))) * 1024
            if max_items:
                self.items = deque(self.items, maxlen=max(100, min(5000, int(max_items))))

    @classmethod
    def scrub(cls, text: str) -> str:
        """把 password=xxx / secret: xxx 这类内容替换掉，避免日志泄露凭据。"""
        return cls._SECRET.sub(r"\1\2***", str(text))

    def add(self, level: str, msg: str) -> None:
        level = level.upper()
        if level not in ("INFO", "WARN", "ERROR"):
            level = "INFO"
        msg = self.scrub(msg)[:2000]
        now = time.time()
        rec = {"ts": round(now, 3),
               "t": datetime.fromtimestamp(now).strftime("%m-%d %H:%M:%S"),
               "level": level, "msg": msg}
        check = False
        with self.lock:
            self.items.append(rec)
            self.total += 1
            self._writes += 1
            if self._writes >= 40:
                self._writes = 0
                check = True
        try:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write("%s [%s] %s\n"
                        % (datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S"), level, msg))
            if check:
                self._maybe_rotate()
        except OSError:
            pass                      # 磁盘满 / 权限不足时静默降级为仅内存

    def _maybe_rotate(self) -> None:
        try:
            if os.path.getsize(self.path) <= self.max_bytes:
                return
            old = self.path + ".1"
            try:
                os.remove(old)
            except OSError:
                pass
            atomic_replace(self.path, old)
        except OSError:
            pass

    def file_size(self) -> int:
        total = 0
        for p in (self.path, self.path + ".1"):
            try:
                total += os.path.getsize(p)
            except OSError:
                pass
        return total

    def tail(self, limit: int = 200, level: str = "") -> list:
        with self.lock:
            items = list(self.items)
        if level:
            items = [i for i in items if i["level"] == level]
        return items[-max(1, min(1000, limit)):]

    def clear(self) -> None:
        with self.lock:
            self.items.clear()
            self.total = 0
        for p in (self.path, self.path + ".1"):
            try:
                os.remove(p)
            except OSError:
                pass

    def maintenance(self) -> None:
        """按保留天数清空旧文件，并按大小滚动。"""
        cutoff = time.time() - self.keep_days * 86400
        for p in (self.path, self.path + ".1"):
            try:
                if os.path.getmtime(p) < cutoff and os.path.getsize(p) > 0:
                    open(p, "w", encoding="utf-8").close()
            except OSError:
                pass
        self._maybe_rotate()

    def start_maintenance(self) -> None:
        if self._started:
            return
        self._started = True

        def loop():
            while True:
                time.sleep(3600)          # 每小时检查一次，开销可忽略
                try:
                    self.maintenance()
                except Exception:         # noqa: BLE001
                    pass

        threading.Thread(target=loop, daemon=True, name="log-maintenance").start()


LOG = LogStore(os.path.join(DATA_DIR, "netsentinel.log"))

TRAY = None              # 托盘模块（仅 Windows 且加载成功时非 None），main() 里赋值
CONSOLE = False          # --console 时置 True，日志同时打到标准输出


def log_exc(where: str) -> None:
    """把当前异常记进日志（只保留末几行，避免整页堆栈）。"""
    lines = traceback.format_exc().strip().splitlines()
    brief = " | ".join(l.strip() for l in lines[-4:])
    LOG.add("ERROR", "%s 失败：%s" % (where, brief[:900]))


class AuditStore:
    """操作审计：谁在什么时候改了什么。

    写 JSONL 追加文件 + 内存环（页面倒序展示）。只记「改变系统的动作」，
    不记每次轮询，所以体积很小；超过 2MB 自动折半，避免无限增长。
    """

    MAX_ITEMS = 800
    MAX_BYTES = 2 * 1024 * 1024

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.items: deque = deque(maxlen=self.MAX_ITEMS)
        self._load()
        self._size = self.file_size()

    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-self.MAX_ITEMS:]
        except Exception:
            return
        for ln in lines:
            ln = ln.strip()
            if not ln:
                continue
            try:
                d = json.loads(ln)
            except Exception:
                continue
            if isinstance(d, dict) and d.get("action"):
                self.items.append(d)

    def file_size(self) -> int:
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    def add(self, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
        rec = {"ts": round(time.time(), 1),
               "t": datetime.now().strftime("%m-%d %H:%M:%S"),
               "action": str(action)[:40], "target": str(target)[:80],
               "detail": str(detail)[:300], "ip": str(ip or "-")[:45]}
        with self.lock:
            self.items.append(rec)
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001
            return
        if self.file_size() > self.MAX_BYTES:        # 太大就只留最近一半
            self._compact()

    def _compact(self) -> None:
        with self.lock:
            rows = list(self.items)[-self.MAX_ITEMS // 2:]
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                for r in rows:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
            atomic_replace(tmp, self.path)
        except Exception:  # noqa: BLE001
            log_exc("整理审计日志")

    def tail(self, limit: int = 200, action: str = "") -> list:
        with self.lock:
            rows = list(self.items)
        if action:
            rows = [r for r in rows if action in str(r.get("action", ""))]
        return rows[-limit:][::-1]

    def clear(self) -> None:
        with self.lock:
            self.items.clear()
        try:
            if os.path.exists(self.path):
                os.remove(self.path)
        except OSError:
            pass


AUDIT = AuditStore(os.path.join(DATA_DIR, "audit.log"))


def audit(action: str, target: str = "", detail: str = "") -> None:
    """记录一条审计（自动带上来源 IP，取不到就记 -）。"""
    try:
        ip = request.remote_addr or "-"
    except Exception:            # 非请求上下文（启动阶段）
        ip = "-"
    try:
        AUDIT.add(action, target, detail, ip)
    except Exception:            # noqa: BLE001
        pass


def say(level: str, msg: str) -> None:
    """记日志；仅调试模式（--console）才同时输出到控制台。"""
    LOG.add(level, msg)
    if CONSOLE:
        try:
            print("[NetSentinel] " + msg, flush=True)
        except Exception:            # noqa: BLE001
            pass


# --------------------------------------------------------------------------- #
# 配置持久化
# --------------------------------------------------------------------------- #
class Config:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.need_save = False
        self.data = {"settings": copy.deepcopy(DEFAULT_SETTINGS), "targets": []}
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                settings = copy.deepcopy(DEFAULT_SETTINGS)
                deep_merge(settings, raw.get("settings") or {})
                if not isinstance(settings.get("group_defs"), dict):
                    settings["group_defs"] = {}
                targets = []
                for t in raw.get("targets") or []:
                    t = dict(t)
                    t.setdefault("id", uuid.uuid4().hex[:10])
                    t.setdefault("type", "auto")
                    t.setdefault("note", "")
                    t.setdefault("enabled", True)
                    t.setdefault("group", "")
                    t.setdefault("expect", "")
                    t.setdefault("keyword", "")
                    t.setdefault("maint_until", 0)
                    if t.get("address"):
                        targets.append(t)
                self.data = {"settings": settings, "targets": targets}
                return
            except Exception:  # noqa: BLE001
                log_exc("读取配置文件")
        self.data = {"settings": copy.deepcopy(DEFAULT_SETTINGS),
                     "targets": [dict(t, id=uuid.uuid4().hex[:10], enabled=True) for t in SEED_TARGETS]}
        self.need_save = True            # 首次写入交给启动流程，避免仅 import/--help 就落盘

    def _backup(self, keep: int = 5) -> None:
        """保存前把上一版配置轮转备份，改坏了还能捞回来。"""
        if keep <= 0 or not os.path.exists(self.path):
            return
        try:
            for i in range(keep - 1, 0, -1):
                src = "%s.bak%d" % (self.path, i)
                if os.path.exists(src):
                    atomic_replace(src, "%s.bak%d" % (self.path, i + 1))
            shutil.copy2(self.path, self.path + ".bak1")
        except Exception:            # noqa: BLE001
            pass

    def save(self) -> None:
        with self.lock:
            self._backup(int(((self.data.get("settings") or {}).get("app") or {}).get("config_backup", 5)))
            d = os.path.dirname(self.path)
            os.makedirs(d, exist_ok=True)
            try:
                os.chmod(d, 0o700)          # 目录只允许本用户进入
            except OSError:
                pass
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp, 0o600)        # 里面存着 App Secret / SMTP 密码（Windows 上退化为只读标志，无害）
            except OSError:
                pass
            atomic_replace(tmp, self.path)

    @property
    def settings(self) -> dict:
        return self.data["settings"]

    @property
    def targets(self) -> list:
        return self.data["targets"]

    def find(self, tid: str):
        for t in self.targets:
            if t["id"] == tid:
                return t
        return None


# --------------------------------------------------------------------------- #
# 计划维护窗口：目标级 / 分组级 / 全局
# --------------------------------------------------------------------------- #
def maint_until(target: dict) -> float:
    """返回该目标的维护结束时间（0 表示不在维护中）。"""
    try:
        m = CFG.settings.get("maintenance") or {}
    except NameError:
        return 0.0
    until = float(m.get("all_until") or 0)
    grp = str(target.get("group") or "").strip()
    if grp:
        until = max(until, float((m.get("groups") or {}).get(grp) or 0))
    until = max(until, float(target.get("maint_until") or 0))
    return until


def in_maintenance(target: dict) -> bool:
    return maint_until(target) > time.time()


def maint_state() -> dict:
    """给前端看的维护摘要（自动剔除已过期的分组维护）。"""
    m = CFG.settings.setdefault("maintenance", {"all_until": 0, "groups": {}, "note": ""})
    now = time.time()
    groups = {k: v for k, v in (m.get("groups") or {}).items() if float(v or 0) > now}
    if len(groups) != len(m.get("groups") or {}):
        m["groups"] = groups
    all_until = float(m.get("all_until") or 0)
    return {"all_until": all_until if all_until > now else 0,
            "until": all_until if all_until > now else 0,
            "groups": groups, "note": m.get("note") or "",
            "active": bool(all_until > now or groups)}


# --------------------------------------------------------------------------- #
# 地址解析
# --------------------------------------------------------------------------- #
class ProbeError(Exception):
    """探测失败，携带归类后的故障类型。"""

    def __init__(self, kind: str, message: str, http_status: int | None = None):
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.http_status = http_status


# 云主机元数据地址：被探测方拿到响应就能读到云账号临时凭证，默认禁止监控
BLOCKED_HOSTS = {
    "169.254.169.254", "100.100.100.200", "metadata.google.internal",
    "metadata.tencentyun.com", "fd00:ec2::254",
}
HOST_RE = re.compile(r"^[A-Za-z0-9._:\-]+$")


def validate_host(host: str) -> None:
    """校验主机名/IP，避免把奇怪的字符带进 ping/curl 命令或 URL 里。"""
    if not host:
        raise ValueError("无法识别主机名/IP")
    if len(host) > 253:
        raise ValueError("主机名过长")
    if not HOST_RE.match(host):
        raise ValueError("主机名只能包含字母、数字、点、横线与冒号")
    if host.startswith("-"):
        raise ValueError("主机名不能以横线开头")


def parse_target(t: dict) -> dict:
    """把用户填写的地址解析成 {kind, scheme, host, port, path}。"""
    raw = (t.get("address") or "").strip()
    if not raw:
        raise ValueError("地址不能为空")
    if len(raw) > 200:
        raise ValueError("地址过长（最多 200 字符）")
    if " " in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("地址中不能包含空格或控制字符")
    if "@" in raw:
        raise ValueError("地址中不要带账号密码（如 http://user:pass@host）")
    ttype = (t.get("type") or "auto").lower()
    scheme, host, port, path = None, "", None, "/"

    if ttype == "push":
        if not re.match(r"^[A-Za-z0-9_-]{8,48}$", raw):
            raise ValueError("心跳目标的标识不正确（由系统自动生成，请勿手工填写）")
        return {"kind": "push", "scheme": "push", "host": raw, "port": None, "path": "/"}

    if "://" in raw:
        u = urlsplit(raw)
        scheme = (u.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise ValueError("仅支持 http:// 或 https:// 开头的地址")
        host, port = u.hostname or "", u.port
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
    else:
        m = re.match(r"^\[([0-9a-fA-F:]+)\](?::(\d+))?$", raw)      # IPv6
        if m:
            host, port = m.group(1), (int(m.group(2)) if m.group(2) else None)
        else:
            m = re.match(r"^([^:/?#\s]+)(?::(\d{1,5}))?/?$", raw)
            if not m:
                raise ValueError("地址格式不正确，示例：10.10.20.31:8080、192.168.1.1 或 http://portal.corp.local")
            host, port = m.group(1), (int(m.group(2)) if m.group(2) else None)

    validate_host(host)
    try:
        block_meta = (CFG.settings.get("security") or {}).get("block_metadata", True)
    except NameError:                      # 模块初始化阶段还没有 CFG
        block_meta = True
    if block_meta and host.lower() in BLOCKED_HOSTS:
        raise ValueError("出于安全考虑，云主机元数据地址不允许作为监控目标"
                         "（如确有需要，可在设置里关闭该限制）")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("端口需在 1-65535 之间")

    if ttype == "dns":                            # 只做域名解析检查
        if port or scheme:
            raise ValueError("DNS 检查只填域名，不要带端口或 http:// 前缀")
        return {"kind": "dns", "scheme": "dns", "host": host, "port": None, "path": "/"}

    if scheme:                                    # 写了协议头 → HTTP 探测
        kind = "tcp" if ttype == "tcp" else "http"
        port = port or (443 if scheme == "https" else 80)
    elif ttype == "http":
        kind, scheme, port = "http", "http", port or 80
    elif ttype == "tcp":
        kind, port = "tcp", port or 80
    elif ttype == "icmp":
        kind, port = "icmp", None
    else:                                         # auto：有端口→TCP，无端口→ICMP
        kind = "tcp" if port else "icmp"

    return {"kind": kind, "scheme": scheme or "http", "host": host,
            "port": port, "path": path or "/"}


# --------------------------------------------------------------------------- #
# 探测实现
# --------------------------------------------------------------------------- #
def _decode_console(raw: bytes) -> str:
    """解码系统命令输出。

    Windows 的 ping / tracelist 输出用的是 ANSI 代码页（简体中文为 GBK），
    Linux 是 UTF-8。直接按 UTF-8 解会把中文变成乱码，导致「无法访问目标主机」
    这类判断失效，所以按实际编码依次尝试。
    """
    for enc in (("utf-8", locale.getpreferredencoding(False), "gbk", "cp936")
                if os.name != "nt" else
                (locale.getpreferredencoding(False), "gbk", "cp936", "utf-8")):
        if not enc:
            continue
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def _no_window_kwargs() -> dict:
    """Windows 下隐藏子进程控制台窗口。

    用 pythonw.exe 或把程序注册成服务时，每执行一次 ping 都会闪一个黑框；
    CREATE_NO_WINDOW 可以避免。其它平台返回空字典。
    """
    if os.name == "nt":
        return {"creationflags": 0x08000000}      # CREATE_NO_WINDOW
    return {}


def _icmp_probe(host: str, timeout: float) -> float:
    """返回耗时(ms)；失败抛 ProbeError。依赖系统 ping 命令，无需 root。"""
    if os.name == "nt":
        # Windows 默认按名字解析，显式指定协议族才能探测 IPv6 字面量
        cmd = ["ping", "-6" if ":" in host else "-4",
               "-n", "1", "-w", str(int(timeout * 1000)), host]
        hard_timeout = timeout * 2 + 5       # ping 自身可能额外等待 ARP / DNS
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), host]
        hard_timeout = timeout + 3
    t0 = time.perf_counter()
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=hard_timeout, **_no_window_kwargs())
    except FileNotFoundError:
        raise ProbeError("PING_MISSING", "系统未安装 ping 命令，无法做 ICMP 探测")
    except subprocess.TimeoutExpired:
        raise ProbeError("TIMEOUT", f"ICMP 探测超时（>{timeout:g}s 无响应）")
    out = _decode_console(p.stdout or b"")
    low = out.lower()
    ms = (time.perf_counter() - t0) * 1000
    if p.returncode == 0:
        return ms
    # 主机名解析失败（Windows: "Ping 请求找不到主机" / "could not find host"）
    if ("找不到主机" in out or "could not find host" in low
            or "unknown host" in low or "name or service not known" in low):
        raise ProbeError("DNS_FAIL", "域名解析失败（无法把主机名解析成 IP）")
    if ("无法访问目标主机" in out or "目标主机无法访问" in out
            or "unreachable" in low or "不可达" in out):
        raise ProbeError("UNREACH", "目标主机不可达（Destination Host Unreachable）")
    raise ProbeError("TIMEOUT", "目标主机无 ICMP 响应（可能被防火墙禁 ping，或主机离线）")


def _tcp_probe(host: str, port: int, timeout: float) -> float:
    t0 = time.perf_counter()
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        ms = (time.perf_counter() - t0) * 1000
    finally:
        sock.close()
    return ms


def _http_probe(host: str, port: int, path: str, scheme: str,
                timeout: float, verify_tls: bool, method: str = "head") -> tuple[int, float]:
    """发起一次极轻量的 HTTP 探测。

    默认用 HEAD：不下载响应体，内网带宽占用只有几百字节。
    部分老旧系统对 HEAD 返回 405/501，此时自动回退 GET，但只读前 4KB 就断开。
    """
    method = (method or "head").upper()
    t0 = time.perf_counter()
    if scheme == "https":
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    hdrs = {"User-Agent": UA, "Accept": "*/*",
            "Accept-Encoding": "identity",     # 不要压缩，省去服务端 CPU
            "Connection": "close"}             # 及时释放内网设备的会话表
    try:
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        if method == "HEAD" and resp.status in (405, 501):
            conn.close()
            return _http_probe_get(host, port, path, scheme, timeout, verify_tls, t0)
        try:
            resp.read(4096)
        except Exception:
            pass
        ms = (time.perf_counter() - t0) * 1000
        return resp.status, ms
    finally:
        conn.close()


def _http_probe_get(host: str, port: int, path: str, scheme: str,
                    timeout: float, verify_tls: bool, t0: float) -> tuple[int, float]:
    if scheme == "https":
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*",
                                           "Accept-Encoding": "identity",
                                           "Connection": "close"})
        resp = conn.getresponse()
        try:
            resp.read(4096)
        except Exception:
            pass
        return resp.status, (time.perf_counter() - t0) * 1000
    finally:
        conn.close()


def _dns_probe(host: str) -> tuple[float, list]:
    """只用系统解析器解析域名，返回 (耗时ms, IP 列表)。

    走 getaddrinfo 而不是自建 DNS 查询：内网 DNS 往往只在系统解析链路上
    （search domain、DNS 后缀、hosts）才完整，自己发包反而会漏。
    """
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, None)
    ms = (time.perf_counter() - t0) * 1000
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip and ip not in ips:
            ips.append(ip)
    return ms, ips


def _http_probe_text(host: str, port: int, path: str, scheme: str,
                     timeout: float, verify_tls: bool) -> tuple[int, float, str]:
    """GET 并读回正文（最多 32KB），用于关键字断言。"""
    t0 = time.perf_counter()
    if scheme == "https":
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*",
                                           "Accept-Encoding": "identity",
                                           "Connection": "close"})
        resp = conn.getresponse()
        raw = b""
        try:
            raw = resp.read(32768)
        except Exception:  # noqa: BLE001
            pass
        ms = (time.perf_counter() - t0) * 1000
        try:
            text = raw.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            text = ""
        return resp.status, ms, text
    finally:
        conn.close()


def classify_exception(exc: BaseException) -> str:
    if isinstance(exc, socket.gaierror):
        return "DNS_FAIL"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "TLS_CERT"
    if isinstance(exc, ssl.SSLError):
        return "TLS"
    if isinstance(exc, ConnectionRefusedError):
        return "REFUSED"
    if isinstance(exc, ConnectionResetError):
        return "RESET"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "TIMEOUT"
    if isinstance(exc, OSError):
        if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, 51, 65):
            return "UNREACH"
        if exc.errno == errno.ECONNREFUSED:
            return "REFUSED"
        if exc.errno == errno.ECONNRESET:
            return "RESET"
        if exc.errno == errno.ETIMEDOUT:
            return "TIMEOUT"
    return "UNKNOWN"


def check_target(t: dict, settings: dict) -> dict:
    """探测单个目标，返回结果字典（含诊断信息）。

    status 语义：
      up       —— 可用且响应正常
      degraded —— 可用但体验受损（延迟超阈值 / 返回 4xx）
      down     —— 不可用
    avail 字段把 up/degraded 统一视为「可用」，可用率统计以此为准。
    """
    ts = time.time()
    timeout = float(settings.get("timeout", 3.0))
    slow_ms = float(settings.get("slow_ms", 1500))
    probe_cfg = settings.get("probe") or {}
    method = str(probe_cfg.get("http_method") or "head")
    base = {"ts": ts, "checked_at": datetime.fromtimestamp(ts).strftime("%H:%M:%S")}

    if (t.get("type") or "").lower() == "push":
        # 被动心跳由调度器按「上报超时」判断，不走主动探测
        return {**base, "status": "pending", "avail": True, "latency_ms": None,
                "http_status": None, "detail": "被动心跳目标，等待上报", "diagnosis": None}

    try:
        p = parse_target(t)
    except ValueError as e:
        return {**base, "status": "down", "avail": False, "latency_ms": None, "http_status": None,
                "detail": str(e), "diagnosis": build_diagnosis("CONFIG", {})}

    try:
        if p["kind"] == "dns":
            ms, ips = _dns_probe(p["host"])
            expect = split_list(t.get("expect") or "")
            got = "、".join(ips[:3]) or "（无记录）"
            if expect:
                hit = [ip for ip in expect if ip in ips]
                if not hit:
                    raise ProbeError(
                        "DNS_MISMATCH",
                        "解析结果不符合预期：期望 %s，实际 %s" % ("、".join(expect[:3]), got))
                detail = "解析符合预期：%s · %.0f ms" % ("、".join(hit[:3]), ms)
            else:
                detail = "解析成功：%s · %.0f ms" % (got, ms)
            http_status = None
        elif p["kind"] == "icmp":
            ms = _icmp_probe(p["host"], timeout)
            detail = f"ICMP 可达 · {ms:.0f} ms"
            http_status = None
        elif p["kind"] == "tcp":
            ms = _tcp_probe(p["host"], p["port"], timeout)
            detail = f"TCP {p['port']} 端口连接成功 · {ms:.0f} ms"
            http_status = None
        else:
            kw = str(t.get("keyword") or "").strip()
            if kw:
                http_status, ms, body = _http_probe_text(
                    p["host"], p["port"], p["path"], p["scheme"], timeout,
                    bool(settings.get("verify_tls")))
                detail = f"HTTP {http_status} · {ms:.0f} ms"
                if http_status < 400 and kw not in body:
                    raise ProbeError("CONTENT",
                                     f"返回 {http_status}，但正文中找不到「{kw}」（可能是错误页或登录页）")
            else:
                http_status, ms = _http_probe(p["host"], p["port"], p["path"],
                                              p["scheme"], timeout,
                                              bool(settings.get("verify_tls")), method)
                detail = f"HTTP {http_status} · {ms:.0f} ms"
            if http_status >= 500:
                return {**base, "status": "down", "avail": False, "latency_ms": round(ms),
                        "http_status": http_status, "detail": detail,
                        "diagnosis": build_diagnosis("HTTP_5XX", p, http_status)}
            if 400 <= http_status < 500:
                return {**base, "status": "degraded", "avail": True, "latency_ms": round(ms),
                        "http_status": http_status, "detail": detail,
                        "diagnosis": build_diagnosis("HTTP_4XX", p, http_status)}
    except ProbeError as e:
        return {**base, "status": "down", "avail": False, "latency_ms": None,
                "http_status": e.http_status, "detail": e.message,
                "diagnosis": build_diagnosis(e.kind, p, e.http_status)}
    except Exception as e:  # noqa: BLE001
        kind = classify_exception(e)
        friendly = {
            "DNS_FAIL": "域名解析失败（DNS 无法得到对应 IP）",
            "TIMEOUT": f"连接超时（{timeout:g}s 内无响应）",
            "REFUSED": "目标端口拒绝连接（端口未开放）",
            "UNREACH": "网络不可达（本机没有到目标网段的路由）",
            "RESET": "连接被对端重置",
            "TLS_CERT": "证书校验失败",
            "TLS": "TLS 握手失败",
        }.get(kind, f"探测失败：{type(e).__name__}: {e}"[:200])
        return {**base, "status": "down", "avail": False, "latency_ms": None, "http_status": None,
                "detail": friendly, "error": f"{type(e).__name__}: {e}"[:300],
                "diagnosis": build_diagnosis(kind, p)}

    if ms > slow_ms:
        return {**base, "status": "degraded", "avail": True, "latency_ms": round(ms),
                "http_status": http_status,
                "detail": f"{detail}（超过 {slow_ms:.0f} ms 阈值）",
                "diagnosis": build_diagnosis("SLOW", p, http_status)}
    return {**base, "status": "up", "avail": True, "latency_ms": round(ms),
            "http_status": http_status, "detail": detail, "diagnosis": None}


# --------------------------------------------------------------------------- #
# 故障诊断知识库：可能原因 / 解决方法 / 排查命令
# --------------------------------------------------------------------------- #
def build_diagnosis(kind: str, p: dict | None, http_status: int | None = None) -> dict:
    p = p or {}
    host = p.get("host") or "<主机>"
    port = p.get("port")
    scheme = p.get("scheme") or "http"
    path = p.get("path") or "/"
    port_s = str(port) if port else ("443" if scheme == "https" else "80")
    hostport = host if str(port) in ("80", "443", "None") else f"{host}:{port}"
    url = f"{scheme}://{hostport}{path}"
    win = os.name == "nt"
    port_cmd = (f'Test-NetConnection {host} -Port {port_s}' if win
                else f"nc -vz {host} {port_s}")

    if kind == "DNS_FAIL":
        title = "域名无法解析"
        causes = [
            "内网域名需要企业 DNS 才能解析，当前机器的 DNS 未指向内网 DNS 服务器",
            "域名拼写错误，或漏写内部后缀（如 .corp.local / .com.cn）",
            "不在办公网、未连接 VPN，无法访问内网 DNS",
            "hosts 文件缺少静态映射，或 DNS 记录已过期/被回收",
        ]
        solutions = [
            f"用内网 DNS 显式验证解析：nslookup {host} <内网DNS地址>",
            "检查网卡 DNS 设置；临时可在 hosts 中加入 “IP 域名” 映射应急",
            "确认是否需要先连接 VPN / 是否处于允许访问的网段",
            "改用“IP:端口”的方式监控，绕过 DNS 环节",
        ]
        commands = [f"nslookup {host}", f"ping {host}", f"curl -v {url}"]
    elif kind == "TIMEOUT":
        title = "连接超时（无响应）"
        causes = [
            "目标主机不可达：宕机、断电、交换机端口或网线异常",
            "防火墙/安全组对该端口做了 DROP（静默丢弃），未放行探测源 IP",
            "跨网段路由缺失，或 VLAN/安全域 ACL 拦截",
            "VPN 隧道断开，或链路拥塞导致严重丢包",
            "服务进程假死：请求排队、线程池/连接池耗尽，无法及时响应",
        ]
        solutions = [
            "先 ping 判断三层是否可达，再测端口是否开放",
            "用 traceroute / mtr 定位从哪一跳开始丢包或中断",
            "联系网络管理员检查防火墙策略、路由与 ACL",
            "登录目标服务器查看服务进程与端口监听状态、系统负载",
            "若为链路拥塞，检查带宽占用并适当放宽探测超时",
        ]
        commands = [f"ping {host}", f"traceroute {host}", port_cmd]
    elif kind == "REFUSED":
        title = "端口拒绝连接"
        causes = [
            "目标端口没有服务在监听（服务未启动、已退出或正在重启）",
            "服务只监听 127.0.0.1，未监听内网地址（绑定配置问题）",
            "端口号填写错误，或服务已改到其他端口",
            "防火墙配置为 REJECT，直接回 RST/icmp-port-unreachable",
        ]
        solutions = [
            f"在目标服务器确认监听：netstat -lntp | findstr :{port_s}（Windows）或 netstat -lntp | grep :{port_s}",
            "检查并重启服务（systemctl status / 服务管理器），确认启动日志无报错",
            "核对应用配置文件、反向代理/负载均衡的后端端口是否一致",
            "检查目标机与本机的防火墙放行规则",
        ]
        commands = [f"netstat -lntp | grep :{port_s}", f"curl -v {url}", port_cmd]
    elif kind == "UNREACH":
        title = "网络不可达"
        causes = [
            "本机缺少到目标网段的路由，或默认网关配置错误",
            "目标网段与当前网段被隔离（不同 VLAN / 安全域）",
            "IP 地址已变更、被回收，或该地址本就不属于在用网段",
        ]
        solutions = [
            "检查本机路由表与网关：route print（Windows）/ ip route（Linux/macOS）",
            "确认网关可达，并确认目标 IP 是否仍然有效",
            "与网络管理员确认跨网段访问策略，必要时开通 ACL",
        ]
        commands = ["ip route" if not win else "route print", f"ping {host}", port_cmd]
    elif kind == "RESET":
        title = "连接被重置"
        causes = [
            "服务端进程崩溃、被重启，或触发了自我保护",
            "并发连接数/线程池耗尽，服务端主动断开",
            "中间设备（WAF、负载均衡、上网行为管理）重置连接",
            "TLS 握手被中间设备拦截或证书链协商失败",
        ]
        solutions = [
            "查看服务端错误日志与重启记录，确认崩溃时间点是否吻合",
            "检查连接数与限流配置，必要时扩容或调大连接池",
            "检查 WAF / 负载均衡的健康检查与策略是否误拦",
            "改用 TCP 或 HTTP 探测，判断问题是否只在 HTTPS 层",
        ]
        commands = [f"curl -v {url}", port_cmd, f"openssl s_client -connect {host}:{port_s}"]
    elif kind in ("TLS", "TLS_CERT"):
        title = "TLS / 证书错误"
        causes = [
            "证书已过期，或证书链不完整（缺中间证书）",
            "自签名证书未被系统信任（内网常见）",
            "证书域名与访问域名不一致（SAN 不匹配）",
            "服务器系统时间偏差过大，导致校验失败",
            "TLS 版本或加密套件不兼容",
        ]
        solutions = [
            f"查看证书有效期与签发链：openssl s_client -connect {host}:{port_s} -servername {host}",
            "核对访问域名是否在证书 SAN 列表中；用 IP 访问 HTTPS 时必然不匹配",
            "校准服务器与本机时间（NTP）",
            "将内网 CA 证书导入受信任根存储",
            "仅需判断连通性时，可在「设置」中关闭“校验证书”",
        ]
        commands = [f"openssl s_client -connect {host}:{port_s} -servername {host}",
                    f"curl -vk {url}", "date"]
    elif kind == "HTTP_5XX":
        title = f"服务端错误（HTTP {http_status or '5xx'}）"
        causes = [
            "应用内部异常：代码缺陷、配置错误、依赖初始化失败",
            "后端依赖不可用：数据库、缓存、认证服务、第三方接口",
            "资源耗尽：内存溢出、连接池打满、磁盘写满",
            "刚发布新版本或变更配置，引发故障",
            "反向代理/网关错误（502/504 常见于后端不可达或超时）",
        ]
        solutions = [
            "查看应用日志中同一时间点的异常堆栈与错误码",
            "逐个验证依赖服务（数据库/缓存/认证）连通性与状态",
            "检查服务器 CPU、内存、磁盘、文件句柄：free -m、df -h、top",
            "502/504 时重点检查反向代理到后端的网络与健康检查状态",
            "必要时回滚最近的发布或配置变更，并通知应用负责人",
        ]
        commands = [f"curl -i {url}", "df -h", "free -m", "tail -n 200 <应用日志>"]
    elif kind == "HTTP_4XX":
        title = f"访问被拒绝（HTTP {http_status or '4xx'}）"
        causes = [
            "接口需要登录态或 Token，直接 GET 会被拒绝（401）",
            "探测源 IP 不在白名单，或账号无权限（403）",
            "访问路径变更、大小写不符，或探测地址写错（404）",
            "触发限流/防爬策略（429）",
        ]
        solutions = [
            "确认该路径是否需要鉴权；建议改为监控 /health 之类的健康检查接口",
            "核对 URL 路径、结尾斜杠与大小写是否与真实地址一致",
            "联系应用管理员把探测源 IP 加入白名单",
            "429 时降低检测频率或联系管理员调整限流阈值",
        ]
        commands = [f"curl -i {url}", f"curl -I {url}"]
    elif kind == "SLOW":
        title = "响应缓慢"
        causes = [
            "服务端处理耗时长：慢 SQL、全表扫描、大文件生成",
            "目标服务器负载偏高（CPU / 内存 / 磁盘 IO）",
            "链路带宽拥塞或跨地域访问，网络抖动大",
            "反向代理/网关排队，或后端连接池不足",
            "探测超时与慢阈值设置过严，偶发抖动即被判为异常",
        ]
        solutions = [
            "观察延迟趋势：偶发抖动可先观察，持续劣化需立即排查",
            "查看服务端耗时分解（访问日志/APM），定位慢在应用还是依赖",
            "检查带宽占用与链路质量（mtr 观察丢包与抖动）",
            "必要时扩容后端、优化慢查询，或按实际情况调整慢阈值",
        ]
        commands = [f"curl -w 'time_total: %{{time_total}}s\\n' -o /dev/null -s {url}",
                    f"mtr -rw -c 20 {host}"]
    elif kind == "DNS_MISMATCH":
        title = "域名解析结果与预期不符"
        causes = [
            "DNS 记录被改到了新地址，但监控里的期望值没同步更新",
            "多台 DNS 服务器数据不一致，本机问到的是旧记录（缓存未过期）",
            "域名被劫持或被内网 DNS 策略改写",
            "目标做了双活/负载均衡，解析结果本来就轮换多个 IP",
        ]
        solutions = [
            "用 nslookup 分别问各台内网 DNS，比对 A 记录是否一致",
            "清理本机 DNS 缓存后重试（Windows: ipconfig /flushdns）",
            "若服务本来就有多个 IP，把期望值改成多个（逗号分隔），或留空只看能否解析",
            "确认最近是否做过解析变更、切换或迁移",
        ]
        commands = [f"nslookup {host}", f"nslookup {host} <内网DNS地址>",
                    "ipconfig /flushdns" if win else "systemd-resolve --flush-caches"]
    elif kind == "CONTENT":
        title = "返回内容不符合预期"
        causes = [
            "服务返回的是错误页、维护页或登录页，状态码却是 200",
            "后端某台节点异常，负载均衡把请求转到了坏节点",
            "页面改版或接口字段调整，关键字已不再出现",
            "被 WAF / 上网行为管理插入拦截页面",
        ]
        solutions = [
            "用 curl 直接看返回正文，确认是真实业务页还是错误页",
            "多请求几次，判断是否只有部分节点异常（轮询到坏节点）",
            "核对关键字是否仍然正确（区分大小写），必要时改成正则外的稳定片段",
            "确认没有触发风控拦截；必要时把探测源 IP 加白",
        ]
        commands = [f"curl -s {url} | head -c 500", f"curl -I {url}"]
    elif kind == "PUSH_MISS":
        title = "心跳上报超时"
        causes = [
            "定时任务没有按时执行（计划任务被禁用、机器关机或休眠）",
            "上报脚本执行报错，或网络不通导致请求没发出来",
            "上报间隔设置得比任务实际周期还短，正常也会频繁超时",
            "脚本里的地址/令牌被改过，请求打到了别处",
        ]
        solutions = [
            "在目标机上手动跑一次上报脚本，看是否返回 ok",
            "检查计划任务（Windows 任务计划程序 / crontab）上次运行结果",
            "把「期望上报间隔」设为任务周期 + 余量（例如每 5 分钟的任务填 360 秒）",
            "核对上报地址与令牌是否与页面显示的一致",
        ]
        commands = [f"curl -s <上报地址>"]
    elif kind == "PING_MISSING":
        title = "无法执行 ICMP 探测"
        causes = ["系统未安装 ping 命令（精简版容器/系统常见）"]
        solutions = ["改用“IP:端口”的 TCP 探测，或写完整 HTTP 地址",
                     "在容器镜像中安装 iputils-ping 后重启服务"]
        commands = ["apt-get install -y iputils-ping"]
    elif kind == "CONFIG":
        title = "目标地址配置有误"
        causes = ["地址为空或格式不符合要求"]
        solutions = ["按以下格式填写：192.168.1.1、10.10.20.31:8080、http://portal.corp.local/path"]
        commands = []
    else:
        title = "未知错误"
        causes = ["网络层或协议层返回了未归类的异常",
                  "可能是中间设备干扰、协议不匹配或目标非预期服务"]
        solutions = ["查看下方原始错误信息，结合 curl/telnet 手工复现",
                     "确认目标的端口与协议是否匹配（例如对 HTTPS 端口发起 HTTP 请求）"]
        commands = [f"curl -v {url}", port_cmd]

    return {"kind": kind, "title": title, "causes": causes,
            "solutions": solutions, "commands": [c for c in commands if c]}


# --------------------------------------------------------------------------- #
# 告警通知：飞书自建应用（主）+ SMTP 邮件（兜底）
# --------------------------------------------------------------------------- #
FEISHU_HINTS = {
    10003: "（App ID / App Secret 不合法，或应用不存在，请到开发者后台核对）",
    99991663: "（App ID / App Secret 不匹配，或凭证已失效，请重新复制）",
    99991661: "（缺少 access token）",
    99991672: "（应用权限不足：需在开放平台开通 im:message:send_as_bot 并发布版本）",
    230002: "（机器人与接收方不在同一会话，或接收人不在应用可用范围内）",
    230013: "（接收人不存在 / 未开通飞书，请核对邮箱或 open_id）",
    230001: "（参数错误：检查 receive_id 与接收人类型是否匹配）",
}


class NotifyError(Exception):
    pass


# --------------------------------------------------------------------------- #
# 代理（只作用于飞书通道，探测流量与邮件一律直连）
# --------------------------------------------------------------------------- #
PROXY_SCHEMES = ("http", "https", "socks5", "socks5h", "socks4")


def parse_proxy(raw: str | None) -> dict | None:
    """解析代理地址；空值表示直连。

    支持写法：proxy.corp.local:8080 / http://user:pass@proxy.corp.local:8080 /
             socks5h://127.0.0.1:1080
    """
    s = (raw or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    try:
        u = urlsplit(s)
        port = u.port
    except ValueError:
        raise NotifyError(f"代理地址无法解析：{raw}（正确写法如 http://proxy.corp.local:8080）")
    scheme = (u.scheme or "http").lower()
    if scheme not in PROXY_SCHEMES:
        raise NotifyError(f"不支持的代理协议 {scheme}，请用 http:// 、https:// 或 socks5://")
    if not u.hostname:
        raise NotifyError("代理地址缺少主机名，正确写法如 http://proxy.corp.local:8080")
    if port is None:
        port = 1080 if scheme.startswith("socks") else 8080
    return {
        "scheme": scheme,
        "host": u.hostname,
        "port": port,
        "username": unquote(u.username) if u.username else "",
        "password": unquote(u.password) if u.password else "",
    }


def proxy_to_url(info: dict, hide_password: bool = False) -> str:
    auth = ""
    if info.get("username"):
        pwd = "***" if hide_password else quote(info.get("password") or "", safe="")
        auth = quote(info["username"], safe="") + (":" + pwd if pwd else "") + "@"
    return f"{info['scheme']}://{auth}{info['host']}:{info['port']}"


def mask_proxy(raw: str | None) -> str:
    """对外展示用：把代理里的密码替换为 ***。"""
    try:
        info = parse_proxy(raw)
    except NotifyError:
        return (raw or "").strip()
    return proxy_to_url(info, hide_password=True) if info else ""


def _proxy_hint(info: dict | None) -> str:
    return f"（当前经代理 {info['host']}:{info['port']} 出网，请检查代理可用性/白名单）" if info else ""


def _socks_module():
    try:
        import socks  # type: ignore
        return socks
    except ImportError:
        return None


def _proxy_connect(host: str, port: int, info: dict, timeout: float = 10):
    """按代理类型建立到目标 host:port 的通道。

    返回 (socket, 说明)。http/https 代理走 CONNECT 隧道；socks 走 PySocks。
    """
    if info["scheme"].startswith("socks"):
        socks = _socks_module()
        if socks is None:
            raise NotifyError("使用 socks 代理需要额外安装 PySocks：pip install PySocks"
                              "（或改用企业常见的 http 代理：http://proxy.corp.local:8080）")
        ptype = socks.SOCKS4 if info["scheme"] == "socks4" else socks.SOCKS5
        raw = socks.create_connection(
            (host, port), timeout=timeout, proxy_type=ptype,
            proxy_addr=info["host"], proxy_port=info["port"],
            proxy_rdns=(info["scheme"] != "socks5"),   # socks5h 交给代理解析域名
            proxy_username=info.get("username") or None,
            proxy_password=info.get("password") or None,
        )
        return raw, "SOCKS 隧道已建立"

    sock = socket.create_connection((info["host"], info["port"]), timeout=timeout)
    target = f"{host}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", "Proxy-Connection: keep-alive"]
    if info.get("username"):
        import base64
        token = base64.b64encode(f"{info['username']}:{info.get('password') or ''}".encode()).decode()
        lines.append("Proxy-Authorization: Basic " + token)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    sock.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        sock.close()
        raise NotifyError(f"代理 {info['host']}:{info['port']} 响应超时，未返回 CONNECT 结果")
    head = buf.split(b"\r\n", 1)[0].decode("utf-8", "ignore")
    code = head.split(" ")[1] if len(head.split(" ")) > 1 else "?"
    if not code.startswith("2"):
        sock.close()
        if code == "407":
            raise NotifyError("代理要求认证（407），请在代理地址里带上账号密码：http://user:pass@host:port")
        raise NotifyError(f"代理拒绝建立隧道：{head}")
    return sock, "HTTP CONNECT 隧道已建立"


def _fmt_dt(ts: float | None) -> str:
    return datetime.fromtimestamp(ts or time.time()).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} 秒"
    if seconds < 3600:
        return f"{seconds // 60} 分钟"
    return f"{seconds // 3600} 小时 {seconds % 3600 // 60} 分钟"


def format_alert(target: dict, res: dict, status: str, streak: int = 1) -> str:
    """生成告警文本（飞书 text 消息 / 邮件正文共用）。"""
    d = res.get("diagnosis") or {}
    icon, label = ("🔴", "内网监测告警") if status == "down" else ("🟡", "内网监测提醒")
    name = target.get("name") or target.get("address")
    lines = [
        f"{icon} {label}｜{name}",
        f"地址：{target.get('address')}",
        f"当前状态：{res.get('detail') or status}",
        f"检测时间：{_fmt_dt(res.get('ts'))}（连续 {streak} 次异常）",
    ]
    if d.get("title"):
        lines.append(f"故障类型：{d['title']}")
    if d.get("causes"):
        lines.append("可能原因：\n" + "\n".join("· " + c for c in d["causes"][:3]))
    if d.get("solutions"):
        lines.append("处理建议：\n" + "\n".join(f"{i + 1}. {s}" for i, s in enumerate(d["solutions"][:3])))
    if d.get("commands"):
        lines.append("排查命令：\n" + "\n".join(d["commands"][:3]))
    lines.append("—— NetSentinel 内网连通性监测")
    return "\n".join(lines)


def format_recovery(target: dict, res: dict, down_seconds: float) -> str:
    name = target.get("name") or target.get("address")
    return "\n".join([
        f"✅ 已恢复正常｜{name}",
        f"地址：{target.get('address')}",
        f"当前状态：{res.get('detail') or '可达'}",
        f"故障持续：约 {_fmt_duration(down_seconds)}",
        f"恢复时间：{_fmt_dt(res.get('ts'))}",
        "—— NetSentinel 内网连通性监测",
    ])


def _addr_bucket(target: dict) -> str:
    """给告警收敛用：同一个分组、或同一个 /24 网段的目标归到一桶。"""
    grp = str(target.get("group") or "").strip()
    if grp:
        return "分组「%s」" % grp
    try:
        host = parse_target(target)["host"]
    except Exception:  # noqa: BLE001
        return "其他"
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return host.rsplit(".", 1)[0] + ".0/24"
    return "其他"


def format_digest(items: list, window: int) -> str:
    """把同一时间窗内的多项故障合并成一条，避免刷屏。"""
    downs = [i for i in items if i.get("status") == "down"]
    degs = [i for i in items if i.get("status") != "down"]
    head = "🔴 内网监测汇总｜%d 秒内 %d 项异常" % (window, len(items))
    if degs:
        head += "（其中 %d 项为降级）" % len(degs)
    buckets: dict = {}
    for it in items:
        buckets.setdefault(it.get("bucket") or "其他", []).append(it)
    ordered = sorted(buckets.items(), key=lambda kv: -len(kv[1]))

    lines = [head]
    shared = [k for k, v in ordered if len(v) >= 2 and k != "其他"]
    if shared:
        lines.append("疑似同源：%s —— 同一网段/同一分组内多点同时异常，"
                     "优先怀疑共用链路（上联口、接入交换机、网关、供电）"
                     % "、".join("%s 有 %d 项" % (k, len(buckets[k])) for k in shared[:3]))
    for key, rows in ordered:
        lines.append("")
        lines.append("【%s】%d 项" % (key, len(rows)))
        for r in rows[:12]:
            lines.append("· %s（%s）— %s" % (r.get("name"), r.get("address"),
                                            (r.get("cause") or r.get("detail") or "")[:60]))
        if len(rows) > 12:
            lines.append("· …另有 %d 项" % (len(rows) - 12))
    if len(items) > 1:
        lines.append("")
        lines.append("处理建议：")
        lines.append("1. 先把上面同源的几项当成一个故障排查，不要逐台重启")
        lines.append("2. 用页面上的「故障与处理建议」查看每项的具体排查命令")
        lines.append("3. 如需只看单项通知，可在设置→告警通知里关闭「多项同时故障时合并」")
    lines.append("—— NetSentinel 内网连通性监测")
    return "\n".join(lines)


class Notifier(threading.Thread):
    """把告警投递到飞书 / 邮件。独立线程 + 短窗口合并，避免同时挂多个目标时刷屏。"""

    BATCH_WINDOW = 1.5

    def __init__(self, cfg: Config):
        super().__init__(name="notifier", daemon=True)
        self.cfg = cfg
        self.q: queue.Queue = queue.Queue()
        self.tokens: dict[tuple, tuple] = {}
        self.last = {"ts": None, "ok": None, "detail": ""}
        self.sent_count = 0
        self.lock = threading.Lock()

    # -- 对外 ---------------------------------------------------------------
    def submit(self, text: str) -> None:
        if text:
            self.q.put(text)

    def run(self) -> None:
        while True:
            try:
                batch = [self.q.get()]
                deadline = time.time() + self.BATCH_WINDOW
                while True:
                    left = deadline - time.time()
                    if left <= 0:
                        break
                    try:
                        batch.append(self.q.get(timeout=left))
                    except queue.Empty:
                        break
                text = "\n\n".join(batch) if len(batch) > 1 else batch[0]
                self.deliver(text)
            except Exception:  # noqa: BLE001
                log_exc("告警发送线程")

    def deliver(self, text: str, force: bool = False, only: str | None = None) -> list[dict]:
        n = self.cfg.settings.get("notify") or {}
        if not force and not n.get("enabled"):
            return [{"channel": "-", "ok": True, "detail": "告警通知未启用，已跳过"}]
        channels = [only] if only else (n.get("channels") or [])
        results: list[dict] = []
        if "feishu" in channels:
            try:
                cnt = self.send_feishu(text, n.get("feishu") or {})
                results.append({"channel": "飞书", "ok": True, "detail": f"已发送给 {cnt} 个接收方"})
            except NotifyError as e:
                results.append({"channel": "飞书", "ok": False, "detail": str(e)})
            except Exception as e:  # noqa: BLE001
                results.append({"channel": "飞书", "ok": False, "detail": f"{type(e).__name__}: {e}"})
        if "email" in channels:
            try:
                cnt = self.send_email(text, n.get("email") or {})
                results.append({"channel": "邮件", "ok": True, "detail": f"已发送给 {cnt} 个收件人"})
            except NotifyError as e:
                results.append({"channel": "邮件", "ok": False, "detail": str(e)})
            except Exception as e:  # noqa: BLE001
                results.append({"channel": "邮件", "ok": False, "detail": f"{type(e).__name__}: {e}"})
        if results:
            ok = all(r["ok"] for r in results)
            with self.lock:
                self.last = {"ts": time.time(), "ok": ok,
                             "detail": "；".join(f"{r['channel']}：{r['detail']}" for r in results)}
                if ok:
                    self.sent_count += 1
            say("INFO" if ok else "WARN",
                "告警投递%s：%s" % ("成功" if ok else "失败", self.last["detail"]))
        return results

    # -- 飞书 ---------------------------------------------------------------
    def _http_json(self, url: str, payload: dict, headers: dict, timeout: int = 15,
                   proxy: str | None = None) -> dict:
        """POST 一段 JSON。proxy 只对本次调用生效（飞书专用，不影响探测与邮件）。"""
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json; charset=utf-8"}
        hdrs.update(headers or {})
        info = parse_proxy(proxy)
        if info and info["scheme"].startswith("socks"):
            return self._http_json_socks(url, data, hdrs, timeout, info)

        # 未配置代理时显式禁用环境变量里的代理，避免内网探测被 HTTP_PROXY 影响
        handlers = [urllib.request.ProxyHandler({"http": proxy_to_url(info), "https": proxy_to_url(info)}
                                                if info else {})]
        req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
        try:
            with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            raise NotifyError(f"HTTP {e.code}：{e.read().decode('utf-8', 'ignore')[:200]}"
                              + _proxy_hint(info))
        except urllib.error.URLError as e:
            raise NotifyError(f"无法连接 {urlsplit(url).hostname}：{e.reason}"
                              + (_proxy_hint(info) or "（服务器需能出网访问开放平台，或配置代理）"))
        except Exception as e:  # noqa: BLE001
            raise NotifyError(f"请求失败：{e}" + _proxy_hint(info))
        try:
            return json.loads(body or "{}")
        except json.JSONDecodeError:
            raise NotifyError(f"返回非 JSON 内容：{body[:200]}")

    def _http_json_socks(self, url: str, data: bytes, hdrs: dict, timeout: int, info: dict) -> dict:
        u = urlsplit(url)
        host = u.hostname or ""
        https = u.scheme == "https"
        port = u.port or (443 if https else 80)
        path = u.path + (("?" + u.query) if u.query else "")
        sock, _ = _proxy_connect(host, port, info, timeout)
        conn = None
        try:
            if https:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
                conn = http.client.HTTPSConnection(host, port, timeout=timeout)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = sock
            conn.request("POST", path, body=data, headers=hdrs)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "ignore")
            if resp.status >= 400:
                raise NotifyError(f"HTTP {resp.status}：{body[:200]}" + _proxy_hint(info))
        except NotifyError:
            raise
        except Exception as e:  # noqa: BLE001
            raise NotifyError(f"经 socks 代理请求失败：{e}" + _proxy_hint(info))
        finally:
            try:
                if conn:
                    conn.close()
                else:
                    sock.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            return json.loads(body or "{}")
        except json.JSONDecodeError:
            raise NotifyError(f"返回非 JSON 内容：{body[:200]}")

    def _feishu_token(self, app_id: str, secret: str, domain: str, proxy: str = "") -> str:
        key = (domain, app_id, secret, proxy)
        cached = self.tokens.get(key)
        if cached and cached[1] > time.time() + 60:
            return cached[0]
        url = f"https://open.{domain}/open-apis/auth/v3/tenant_access_token/internal"
        resp = self._http_json(url, {"app_id": app_id, "app_secret": secret}, {}, proxy=proxy)
        code = resp.get("code")
        if code != 0:
            raise NotifyError(f"获取 tenant_access_token 失败：code={code} {resp.get('msg')}"
                              + FEISHU_HINTS.get(code, ""))
        token = resp.get("tenant_access_token")
        if not token:
            raise NotifyError("获取 tenant_access_token 失败：返回中没有 token")
        expire = int(resp.get("expire") or 7200)
        self.tokens[key] = (token, time.time() + expire)
        return token

    def send_feishu(self, text: str, fc: dict) -> int:
        app_id = (fc.get("app_id") or "").strip()
        secret = (fc.get("app_secret") or "").strip()
        rtype = (fc.get("receive_id_type") or "email").strip() or "email"
        domain = (fc.get("domain") or "feishu.cn").strip().strip(".") or "feishu.cn"
        receivers = split_list(fc.get("receivers"))
        if not app_id or not secret:
            raise NotifyError("未填写 App ID / App Secret")
        if not receivers:
            raise NotifyError("未填写接收人")
        if rtype == "email":
            bad = [r for r in receivers if "@" not in r]
            if bad:
                raise NotifyError(f"接收人类型选了「邮箱」，但这些不是邮箱地址：{', '.join(bad)}")
        if rtype == "open_id":
            bad = [r for r in receivers if not r.startswith("ou_")]
            if bad:
                raise NotifyError(f"open_id 通常以 ou_ 开头：{', '.join(bad)}")
        if rtype == "chat_id":
            bad = [r for r in receivers if not r.startswith("oc_")]
            if bad:
                raise NotifyError(f"chat_id 通常以 oc_ 开头：{', '.join(bad)}")

        proxy = (fc.get("proxy") or "").strip()
        token = self._feishu_token(app_id, secret, domain, proxy)
        url = f"https://open.{domain}/open-apis/im/v1/messages?receive_id_type={rtype}"
        ok, errors = 0, []
        for r in receivers:
            try:
                resp = self._http_json(url, {
                    "receive_id": r,
                    "msg_type": "text",
                    "content": json.dumps({"text": text}, ensure_ascii=False),
                }, {"Authorization": "Bearer " + token}, proxy=proxy)
            except NotifyError as e:
                errors.append(f"{r} → {e}")
                continue
            code = resp.get("code")
            if code == 0:
                ok += 1
            else:
                errors.append(f"{r} → code={code} {resp.get('msg')}" + FEISHU_HINTS.get(code, ""))
        if errors:
            raise NotifyError("；".join(errors) + (f"（其余 {ok} 个已成功）" if ok else ""))
        return ok

    # -- 邮件 ---------------------------------------------------------------
    def _smtp_connect(self, ec: dict, host: str, port: int, timeout: int = 15):
        ctx = ssl.create_default_context()
        if ec.get("ssl"):
            try:
                return smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
            except ssl.SSLCertVerificationError:
                # 内网自建邮件网关常用自签证书，证书校验失败时降级为不校验
                return smtplib.SMTP_SSL(host, port, timeout=timeout,
                                        context=ssl._create_unverified_context())
        server = smtplib.SMTP(host, port, timeout=timeout)
        if ec.get("starttls"):
            try:
                server.starttls(context=ctx)
            except ssl.SSLCertVerificationError:
                server.starttls(context=ssl._create_unverified_context())
        return server

    def send_email(self, text: str, ec: dict) -> int:
        host = (ec.get("host") or "").strip()
        if not host:
            raise NotifyError("未填写 SMTP 服务器")
        port = int(ec.get("port") or (465 if ec.get("ssl") else 25))
        user = (ec.get("username") or "").strip()
        pwd = ec.get("password") or ""
        sender = (ec.get("sender") or user).strip()
        recips = split_list(ec.get("receivers"))
        if not sender:
            raise NotifyError("未填写发件地址")
        if not recips:
            raise NotifyError("未填写收件人")
        bad = [r for r in recips if "@" not in r]
        if bad:
            raise NotifyError(f"收件人不是邮箱地址：{', '.join(bad)}")

        subject = text.strip().splitlines()[0][:90] if text.strip() else "NetSentinel 通知"
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = ", ".join(recips)
        msg["X-Mailer"] = "NetSentinel"
        msg.set_content(text)

        try:
            server = self._smtp_connect(ec, host, port)
        except Exception as e:  # noqa: BLE001
            raise NotifyError(f"连接 SMTP {host}:{port} 失败：{e}")
        try:
            if user:
                server.login(user, pwd)
            server.send_message(msg)
        except smtplib.SMTPAuthenticationError as e:
            raise NotifyError(f"SMTP 认证失败（{e.smtp_code}）：多数邮箱需使用「授权码」而不是登录密码")
        except Exception as e:  # noqa: BLE001
            raise NotifyError(f"发送失败：{e}")
        finally:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass
        return len(recips)


# --------------------------------------------------------------------------- #
# 实时可用性调度器
# --------------------------------------------------------------------------- #
class TokenBucket:
    """全局限速闸门。

    容量固定为 1，不放行突发：探测严格按 1/qps 的节奏发出。
    内网慢，最怕的不是总量，而是"一下子来几十个连接"。
    """

    def __init__(self, rate: float):
        self.rate = max(0.05, float(rate))
        self.next_at = time.monotonic()

    def take(self, stop: threading.Event) -> bool:
        while True:
            now = time.monotonic()
            wait = self.next_at - now
            if wait <= 0:
                self.next_at = now + 1.0 / self.rate
                return True
            if stop.wait(min(wait, 0.25)):
                return False


def percentile(values: list, q: float):
    if not values:
        return None
    v = sorted(values)
    k = (len(v) - 1) * q
    f = int(k)
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


def window_stats(samples, now: float, window: float, interval: float):
    """时间加权可用率。

    一次采样代表「它到下一次采样之间」这段时间的状态，而不是简单计数。
    这样"挂了 10 分钟"和"抖了一下"在可用率上会得到不同的权重。
    没有采样的空档最多只按 3 个刷新周期计入，避免服务停摆时把未知时间算成可用。
    """
    start = now - window
    cap = max(60.0, interval * 3)
    observed = 0.0
    up_t = 0.0
    down_t = 0.0
    prev = None
    for s in samples:
        ts, avail = s[0], s[1]
        if prev is not None:
            a = max(prev[0], start)
            b = min(ts, prev[0] + cap, now)
            if b > a and prev[1] is not None:      # None = 维护期，整段跳过
                seg = b - a
                observed += seg
                if prev[1]:
                    up_t += seg
                else:
                    down_t += seg
        prev = (ts, avail)
    if prev is not None:
        a = max(prev[0], start)
        b = min(now, prev[0] + cap)
        if b > a and prev[1] is not None:
            seg = b - a
            observed += seg
            if prev[1]:
                up_t += seg
            else:
                down_t += seg
    if observed <= 0:
        return None, 0.0, 0.0
    return round(100.0 * up_t / observed, 2), observed, down_t


class TargetRuntime:
    """单个目标的运行态：确认状态机 + 可用率采样环 + 故障事件。"""

    MAX_SAMPLES = 1600          # 24h @120s ≈ 720，留足余量

    def __init__(self, tid: str):
        self.tid = tid
        self.status = "pending"     # pending / up / degraded / down
        self.phase = "steady"       # steady / confirm_down / tracking / confirm_up
        self.verifying = None       # "down" / "up"：UI 显示「确认中」
        self.bad = 0
        self.good = 0
        self.next_due = 0.0
        self.last_probe = 0.0
        self.inflight = False
        self.result: dict = {}
        self.samples: deque = deque(maxlen=self.MAX_SAMPLES)   # (ts, avail, ms, status)
        self.inc: dict | None = None
        self.incidents: deque = deque(maxlen=120)
        self.fail_since: float | None = None
        self.ok_since: float | None = None
        self.down_level = 0
        self.baseline_ms: float | None = None
        self.ewma_ms: float | None = None
        self.cache: dict = {}
        self.cache_ts = 0.0
        self.last_push = 0.0        # 被动心跳目标：上次收到上报的时间


class Monitor:
    """自适应探测调度器。

    两个目标同时成立：
      1. 实时 —— 故障在 10 秒内确认，恢复同样快速确认，而不是等下一个大周期；
      2. 不打扰内网 —— 并发数、发包速率都有硬上限，且不放行突发。

    做法是把「健康心跳」和「异常确认」分开：
      · 健康目标按 target_refresh 低频保活（默认 2 分钟）；
      · 一次失败立刻进入确认：confirm_gap 秒后复测，连续 confirm_need 次失败才判故障；
      · 判故障后按 down_interval 跟踪，间隔随故障时长指数退避到上限；
      · 恢复同样要连续 recover_need 次成功才摘掉故障标记。
    这样平均故障发现时间从「半个周期」降到「十几秒」，而稳态流量几乎不变。
    """

    TICK = 0.3
    STATS_FLUSH = 300.0

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.lock = threading.RLock()          # 保护 runtimes
        self.runtimes: dict[str, TargetRuntime] = {}
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.sem = threading.Semaphore(2)
        self.bucket = TokenBucket(2.0)
        self.concurrency = 2
        self.inflight = 0
        self.eff_interval = 120.0
        self.avg_probe = 0.35
        self.recent: deque = deque(maxlen=800)
        self.thread = threading.Thread(target=self._loop, name="scheduler", daemon=True)
        self.notifier = Notifier(cfg)
        self.notified: dict[str, str] = {}
        self.last_sent: dict[tuple, float] = {}
        self.incidents: deque = deque(maxlen=500)
        self.stats_path = os.path.join(os.path.dirname(cfg.path), "stats.json")
        self._last_flush = 0.0
        self._dirty = False
        # 告警收敛：同一时间窗内的多项故障合并成一条
        self.pending: list = []
        self.pending_lock = threading.Lock()
        self.suppressed = 0
        # 按天聚合的长期趋势（默认保留 90 天）
        self.history_path = os.path.join(os.path.dirname(cfg.path), "history.json")
        self.history: dict = {}
        self._history_dirty = False
        self._last_history = 0.0
        self.converger = threading.Thread(target=self._converge_loop,
                                          name="converger", daemon=True)
        self._load_stats()
        self._load_history()
        self.reconfigure()

    # -- 生命周期 -----------------------------------------------------------
    def start(self) -> None:
        self.notifier.start()
        self.thread.start()
        self.converger.start()

    def reconfigure(self) -> None:
        """设置变更后重建闸门。旧的在途探测会释放旧的信号量，互不影响。"""
        p = self.cfg.settings.get("probe") or {}
        conc = max(1, int(p.get("max_concurrency") or 2))
        qps = max(0.2, float(p.get("max_qps") or 2.0))
        self.concurrency = conc
        self.sem = threading.Semaphore(conc)
        self.bucket = TokenBucket(qps)
        self.wake.set()

    # -- 调度 ---------------------------------------------------------------
    def _loop(self) -> None:
        while not self.stop.is_set():
            try:
                dispatched = self._dispatch()
                self._flush_stats()
                self._flush_history()
                if not dispatched:
                    self.wake.wait(0.5)
                    self.wake.clear()
            except Exception:  # noqa: BLE001
                log_exc("调度循环")
                self.wake.wait(1.0)
                self.wake.clear()

    def _update_budget(self, active: int, p: dict) -> None:
        qps = max(0.2, float(p.get("max_qps") or 2.0))
        conc = max(1, int(p.get("max_concurrency") or 2))
        want = max(10.0, float(p.get("target_refresh") or 120))
        avg = max(0.05, self.avg_probe)
        # 实际吞吐同时受「速率上限」和「并发 / 单次耗时」约束
        throughput = min(qps, conc / avg)
        need = active / throughput if active and throughput > 0 else 0
        self.eff_interval = round(max(want, need), 1)

    def _dispatch(self) -> bool:
        settings = dict(self.cfg.settings)
        p = settings.get("probe") or {}
        now = time.time()
        targets = {t["id"]: t for t in list(self.cfg.targets) if t.get("enabled", True)}

        with self.lock:
            for tid in list(self.runtimes):
                rt = self.runtimes[tid]
                if tid not in targets and not rt.inflight:
                    self.runtimes.pop(tid, None)
            for tid in targets:
                if tid not in self.runtimes:
                    rt = TargetRuntime(tid)
                    rt.next_due = now + random.uniform(0, 1.0)   # 首轮轻微错开
                    self.runtimes[tid] = rt

        # 被动心跳目标没有探测动作，只在到点时按「上次上报时间」判定
        for tid in list(targets):
            if (targets[tid].get("type") or "").lower() == "push":
                try:
                    self._push_check(tid, targets[tid], settings, now)
                except Exception:  # noqa: BLE001
                    log_exc("心跳判定")
        with self.lock:
            cands = [(rt.next_due, tid) for tid, rt in self.runtimes.items()
                     if not rt.inflight and rt.next_due <= time.time()
                     and (targets.get(tid, {}).get("type") or "").lower() != "push"]
            if not cands:
                return False
            cands.sort()
            tid = cands[0][1]
            rt = self.runtimes[tid]
            rt.inflight = True
            rt.next_due = now + 3600.0      # 占位：worker 完成后重算，防止重复派发
            self._update_budget(len(targets), p)

        t = targets.get(tid)
        if not t:
            with self.lock:
                rt.inflight = False
                rt.next_due = now
            return False

        sem = self.sem
        if not self.bucket.take(self.stop):        # 速率闸门（会阻塞到下一个时隙）
            with self.lock:
                rt.inflight = False
                rt.next_due = time.time()
            return False
        while not sem.acquire(timeout=0.2):        # 并发闸门
            if self.stop.is_set():
                with self.lock:
                    rt.inflight = False
                    rt.next_due = time.time()
                return False

        with self.lock:
            self.inflight += 1
        threading.Thread(target=self._worker, args=(tid, dict(t), settings, sem),
                         name=f"probe-{tid}", daemon=True).start()
        return True

    def _worker(self, tid: str, t: dict, settings: dict, sem: threading.Semaphore) -> None:
        t0 = time.time()
        res = None
        try:
            res = check_target(t, settings)
        except Exception as e:  # noqa: BLE001
            res = {"ts": time.time(), "checked_at": datetime.now().strftime("%H:%M:%S"),
                   "status": "down", "avail": False, "latency_ms": None, "http_status": None,
                   "detail": f"探测异常：{type(e).__name__}",
                   "diagnosis": build_diagnosis("UNKNOWN", {})}
        finally:
            dur = max(0.001, time.time() - t0)
            with self.lock:
                self.avg_probe = self.avg_probe * 0.85 + dur * 0.15
                self.inflight = max(0, self.inflight - 1)
                self.recent.append(time.time())
                rt = self.runtimes.get(tid)
                if rt:
                    rt.inflight = False
            sem.release()
        try:
            if res is not None:
                self._record(tid, t, res, settings)
        except Exception:  # noqa: BLE001
            log_exc("记录探测结果")
        self.wake.set()

    # -- 状态机 -------------------------------------------------------------
    def _record(self, tid: str, target: dict, res: dict, settings: dict) -> None:
        p = settings.get("probe") or {}
        now = time.time()
        status = res.get("status") or "down"
        avail = bool(res.get("avail", status in ("up", "degraded")))
        confirm_gap = max(1.0, float(p.get("confirm_gap") or 3))
        confirm_need = max(1, int(p.get("confirm_need") or 2))
        recover_need = max(1, int(p.get("recover_need") or 2))
        down_iv = max(5.0, float(p.get("down_interval") or 30))
        down_max = max(down_iv, float(p.get("down_backoff_max") or 180))
        eff = max(10.0, self.eff_interval)

        ev = None
        closed_dur = 0.0
        maint = in_maintenance(target)
        with self.lock:
            rt = self.runtimes.get(tid)
            if not rt:
                rt = TargetRuntime(tid)
                self.runtimes[tid] = rt
            prev = rt.status
            ms = res.get("latency_ms")

            if maint:
                # 维护窗口：照常探测（方便确认恢复），但不告警、不计入可用率
                rt.result = res
                rt.last_probe = now
                rt.samples.append((now, None, ms, "maint"))
                rt.status = "maintenance"
                rt.phase, rt.verifying = "steady", None
                rt.bad, rt.good = 0, 0
                rt.fail_since, rt.ok_since = None, None
                rt.down_level = 0
                rt.cache_ts = 0.0
                self._dirty = True
                rt.next_due = max(now + eff * random.uniform(0.85, 1.15), now + 5)
                return
            if prev == "maintenance":
                prev = "up" if avail else "pending"     # 维护结束后重新判定，不算恢复事件

            # 相对基线的降级判定：服务没挂，但比平时慢了几倍，体验已经受损
            if avail and status == "up" and ms is not None and rt.baseline_ms:
                ratio = float(p.get("degrade_ratio") or 3.0)
                floor = float(p.get("degrade_min_ms") or 800)
                if ms > max(rt.baseline_ms * ratio, floor):
                    status = "degraded"
                    res = dict(res)
                    res["status"] = "degraded"
                    res["detail"] = (f"{res.get('detail') or ''}"
                                     f"（约为基线 {rt.baseline_ms:.0f} ms 的 "
                                     f"{ms / rt.baseline_ms:.1f} 倍）").strip()
                    try:
                        res["diagnosis"] = build_diagnosis("SLOW", parse_target(target))
                    except Exception:  # noqa: BLE001
                        pass

            rt.result = res
            rt.last_probe = now
            rt.samples.append((now, 1 if avail else 0, ms, status))
            rt.cache_ts = 0.0
            self._dirty = True
            self._roll_history(tid, avail, ms)

            if avail and ms is not None:
                rt.ewma_ms = ms if rt.ewma_ms is None else rt.ewma_ms * 0.7 + ms * 0.3
                if status == "up":
                    rt.baseline_ms = ms if rt.baseline_ms is None else rt.baseline_ms * 0.9 + ms * 0.1

            if avail:
                rt.bad = 0
                rt.good += 1
                rt.ok_since = rt.ok_since or now
                if rt.phase == "confirm_up":
                    if rt.good >= recover_need:
                        closed_dur = self._close_incident(rt, rt.ok_since or now, res)
                        rt.phase, rt.verifying = "steady", None
                        rt.status = status
                        rt.fail_since = None
                        rt.down_level = 0
                        nxt = now + eff * random.uniform(0.85, 1.15)
                        ev = ("recover", prev)
                    else:
                        nxt = now + confirm_gap
                elif rt.phase == "tracking":
                    rt.phase, rt.verifying = "confirm_up", "up"
                    nxt = now + confirm_gap
                else:
                    if prev != status and status == "degraded":
                        ev = ("degraded", prev)
                    rt.phase, rt.verifying = "steady", None
                    rt.status = status
                    rt.down_level = 0
                    nxt = now + eff * random.uniform(0.85, 1.15)
            else:
                rt.good = 0
                rt.bad += 1
                rt.ok_since = None
                rt.fail_since = rt.fail_since or now
                if rt.phase == "tracking":
                    rt.verifying = None
                    rt.status = "down"
                    rt.down_level = min(rt.down_level + 1, 8)
                    factor = 2 ** max(0, rt.down_level - 1)
                    nxt = now + min(down_iv * factor, down_max)
                elif rt.bad >= confirm_need:
                    rt.phase, rt.verifying = "tracking", None
                    rt.status = "down"
                    rt.down_level = 0
                    self._open_incident(rt, target, res, rt.fail_since or now)
                    nxt = now + down_iv
                    ev = ("down", prev)
                else:
                    rt.phase, rt.verifying = "confirm_down", "down"
                    if prev not in ("up", "degraded", "down"):
                        rt.status = "down"
                    nxt = now + confirm_gap

            rt.next_due = max(nxt, now + 1.0)

        if ev:
            # 只在「已确认」的状态跃迁时写日志，抖动和复测过程不刷屏
            name = target.get("name") or target.get("address")
            detail = (res.get("detail") or "")[:300]
            if ev[0] == "down":
                say("WARN", "%s 不可用：%s" % (name, detail))
            elif ev[0] == "recover":
                dur = closed_dur or 0
                human = ("%d 分 %d 秒" % (int(dur) // 60, int(dur) % 60)) if dur >= 60 \
                    else ("%d 秒" % int(dur))
                say("INFO", "%s 已恢复（中断约 %s）" % (name, human))
            else:
                say("WARN", "%s 响应明显变慢：%s" % (name, detail))
            try:
                self._evaluate_alert(tid, target, res, ev[0], ev[1], closed_dur, rt.bad)
            except Exception:  # noqa: BLE001
                log_exc("告警判定")

    def _open_incident(self, rt: TargetRuntime, target: dict, res: dict, start: float) -> None:
        d = res.get("diagnosis") or {}
        inc = {"id": uuid.uuid4().hex[:8], "tid": rt.tid,
               "name": target.get("name") or target.get("address"),
               "address": target.get("address"),
               "start": start, "end": None, "dur": None,
               "cause": d.get("title") or res.get("detail") or "不可用",
               "detail": res.get("detail")}
        rt.inc = inc
        self.incidents.append(inc)

    def _close_incident(self, rt: TargetRuntime, end: float, res: dict) -> float:
        inc = rt.inc
        if not inc:
            return 0.0
        inc["end"] = end
        inc["dur"] = max(0.0, end - float(inc.get("start") or end))
        inc["recovered"] = res.get("detail")
        rt.inc = None
        if inc not in rt.incidents:
            rt.incidents.append(inc)
        return inc["dur"]

    # -- 告警 ---------------------------------------------------------------
    def _evaluate_alert(self, tid: str, target: dict, res: dict, kind: str,
                        prev: str | None, down_seconds: float, streak: int) -> None:
        n = self.cfg.settings.get("notify") or {}
        if not n.get("enabled") or prev is None:
            return
        notified = self.notified.get(tid)

        if kind == "recover":
            if notified in ("down", "degraded") and n.get("notify_recovery", True):
                self.notifier.submit(format_recovery(target, res, down_seconds or 0))
            self.notified[tid] = "up"
            return

        if kind == "degraded":
            if not n.get("notify_warn", True) or notified in ("down", "degraded"):
                return
            cur = "degraded"
        else:
            cur = "down"

        key = (tid, cur)
        cooldown = max(0, int(n.get("cooldown_min") or 0)) * 60
        if cooldown and time.time() - self.last_sent.get(key, 0.0) < cooldown:
            return
        self.last_sent[key] = time.time()
        self.notified[tid] = cur
        text = format_alert(target, res, cur, streak)
        if n.get("converge", True):
            # 先压 4 秒：同一时间窗里如果还有别的目标也挂了，就合并成一条
            with self.pending_lock:
                self.pending.append({"ts": time.time(), "text": text, "status": cur,
                                     "name": target.get("name") or target.get("address"),
                                     "address": target.get("address"),
                                     "bucket": _addr_bucket(target),
                                     "cause": (res.get("diagnosis") or {}).get("title") or "",
                                     "detail": res.get("detail") or ""})
        else:
            self.notifier.submit(text)

    # -- 被动心跳（push）----------------------------------------------------
    def _push_check(self, tid: str, target: dict, settings: dict, now: float) -> None:
        """心跳目标不主动探测：只看「距上次上报多久」。"""
        with self.lock:
            rt = self.runtimes.get(tid)
            if not rt or rt.next_due > now:
                return
            rt.next_due = now + 10.0
            last = float(getattr(rt, "last_push", 0) or 0)
        expect = max(30.0, float(target.get("interval") or 300))
        grace = max(10.0, float(target.get("grace") or 60))
        ts = time.time()
        base = {"ts": ts, "checked_at": datetime.fromtimestamp(ts).strftime("%H:%M:%S"),
                "latency_ms": None, "http_status": None}
        if not last:
            res = {**base, "status": "pending", "avail": True,
                   "detail": "尚未收到首次上报（把页面显示的上报地址配到任务里即可）",
                   "diagnosis": None}
        elif now - last > expect + grace:
            late = now - last
            try:
                p = parse_target(target)
            except Exception:  # noqa: BLE001
                p = {}
            res = {**base, "status": "down", "avail": False,
                   "detail": "已连续 %s未收到心跳上报（期望每 %s一次）" % (
                       _fmt_duration(late), _fmt_duration(expect)),
                   "diagnosis": build_diagnosis("PUSH_MISS", p)}
        else:
            res = {**base, "status": "up", "avail": True,
                   "detail": "心跳正常：上次上报 %s前（期望每 %s一次）" % (
                       _fmt_duration(now - last), _fmt_duration(expect)),
                   "diagnosis": None}
        self._record(tid, target, res, settings)

    def mark_push(self, token: str) -> bool:
        """收到一次上报：只更新时间戳，判定交给调度器。"""
        with self.lock:
            for tid, rt in self.runtimes.items():
                t = self.cfg.find(tid)
                if t and (t.get("address") or "") == token:
                    rt.last_push = time.time()
                    if rt.status in ("down", "pending", "maintenance"):
                        rt.next_due = time.time()
                    self.wake.set()
                    return True
            t = [x for x in self.cfg.targets if (x.get("address") or "") == token]
            return bool(t)

    # -- 告警收敛 -----------------------------------------------------------
    def _converge_loop(self) -> None:
        while not self.stop.wait(2.5):
            try:
                self._flush_alerts()
            except Exception:  # noqa: BLE001
                log_exc("告警收敛")

    def _flush_alerts(self) -> None:
        n = self.cfg.settings.get("notify") or {}
        now = time.time()
        with self.pending_lock:
            ready = [x for x in self.pending if now - x["ts"] >= 2.0]
            if not ready:
                return
            self.pending = [x for x in self.pending if now - x["ts"] < 2.0]
        if not n.get("enabled"):
            return
        need = max(2, int(n.get("converge_min") or 3))
        window = max(10, int(n.get("converge_window") or 45))
        if not n.get("converge", True) or len(ready) < need:
            for x in ready:
                self.notifier.submit(x["text"])
            return
        self.notifier.submit(format_digest(ready, window))
        self.suppressed += max(0, len(ready) - 1)
        say("INFO", "告警收敛：%d 项异常合并为 1 条通知" % len(ready))

    # -- 长期趋势：按天聚合 ------------------------------------------------
    def _load_history(self) -> None:
        try:
            with open(self.history_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            data = raw.get("targets") or {}
            if isinstance(data, dict):
                self.history = {str(k): v for k, v in data.items() if isinstance(v, dict)}
        except Exception:
            return

    def _roll_history(self, tid: str, avail, ms) -> None:
        if avail is None:
            return
        day = datetime.now().strftime("%Y-%m-%d")
        d = self.history.setdefault(tid, {}).setdefault(
            day, {"n": 0, "up": 0, "ms_sum": 0.0, "ms_cnt": 0})
        d["n"] += 1
        if avail:
            d["up"] += 1
        if ms:
            d["ms_sum"] += float(ms)
            d["ms_cnt"] += 1
        self._history_dirty = True

    def _flush_history(self, force: bool = False) -> None:
        now = time.time()
        if not force:
            if now - self._last_history < 600 or not self._history_dirty:
                return
        try:
            days = int(((self.cfg.settings or {}).get("app") or {}).get("history_days") or 90)
        except Exception:  # noqa: BLE001
            days = 90
        cutoff = (datetime.now() - timedelta(days=max(7, days))).strftime("%Y-%m-%d")
        with self.lock:
            payload = {"version": 1, "saved_at": round(now, 1), "targets": {}}
            for tid, per_day in self.history.items():
                keep = {k: v for k, v in per_day.items() if k >= cutoff}
                if keep:
                    payload["targets"][tid] = keep
            self.history = payload["targets"]
        tmp = self.history_path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.history_path), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            atomic_replace(tmp, self.history_path)
            self._last_history = now
            self._history_dirty = False
        except Exception:  # noqa: BLE001
            log_exc("写入长期趋势")

    def history_for(self, tid: str, days: int = 30) -> list:
        """返回按天的可用率与平均延迟（旧→新），供详情页画趋势。"""
        with self.lock:
            per_day = dict(self.history.get(tid) or {})
        keys = sorted(per_day.keys())[-max(1, days):]
        out = []
        for k in keys:
            v = per_day.get(k) or {}
            n = int(v.get("n") or 0)
            up = int(v.get("up") or 0)
            cnt = int(v.get("ms_cnt") or 0)
            out.append({"day": k,
                        "samples": n,
                        "uptime": round(up * 100.0 / n, 2) if n else None,
                        "avg_ms": round(float(v.get("ms_sum") or 0) / cnt) if cnt else None})
        return out

    # -- 对外操作 -----------------------------------------------------------
    def schedule_now(self, tid: str) -> None:
        """把目标排到队首（由调度线程在预算内执行），用于新增/启用后尽快出结果。"""
        with self.lock:
            rt = self.runtimes.get(tid)
            if not rt:
                rt = TargetRuntime(tid)
                self.runtimes[tid] = rt
            if not rt.inflight:
                rt.next_due = time.time()
        self.wake.set()

    def run_all(self) -> None:
        now = time.time()
        with self.lock:
            for tid, rt in self.runtimes.items():
                if not rt.inflight:
                    rt.next_due = now
        self.wake.set()

    def check_one(self, tid: str) -> dict:
        """手动重测：只排期，不直接探测，保证不会绕过并发/速率闸门。"""
        self.schedule_now(tid)
        return {"queued": True}

    def forget(self, tid: str) -> None:
        with self.lock:
            rt = self.runtimes.get(tid)
            if rt and not rt.inflight:
                self.runtimes.pop(tid, None)

    def reset_target(self, tid: str) -> None:
        """地址或探测方式被改动后，把该目标的旧采样与趋势清空。

        换个地址之后，历史曲线和可用率就不再是同一个东西了，留着反而误导；
        这里同时标记两份数据为脏，下一次落盘会把它们从磁盘上一起抹掉。
        """
        with self.lock:
            rt = self.runtimes.get(tid)
            if rt and rt.inflight:
                rt.samples = []
                rt.incidents = []
                rt.inc = None
                rt.cache = None
                rt.cache_ts = 0
                rt.seq = 0
            else:
                self.runtimes.pop(tid, None)
            self.history.pop(tid, None)
            self._dirty = True
            self._history_dirty = True

    # -- 统计 ---------------------------------------------------------------
    def stats_for(self, rt: TargetRuntime, interval: float, now: float | None = None) -> dict:
        now = now or time.time()
        if rt.cache and now - rt.cache_ts < 8:
            return rt.cache
        u1, obs1, _d1 = window_stats(rt.samples, now, 3600, interval)
        u24, obs24, down24 = window_stats(rt.samples, now, 86400, interval)
        vals = [s[2] for s in rt.samples if s[2] is not None and s[0] > now - 86400]
        p50 = percentile(vals, 0.5)
        p95 = percentile(vals, 0.95)
        since = now - 86400
        incs = [i for i in rt.incidents if float(i.get("start") or 0) >= since]
        if rt.inc and float(rt.inc.get("start") or 0) >= since:
            incs = incs + [rt.inc]
        incs.sort(key=lambda i: i.get("start") or 0)
        durs = [i.get("dur") for i in incs if i.get("dur") is not None]
        data = {
            "uptime_1h": u1,
            "uptime_24h": u24,
            "observed_1h": round(obs1),
            "observed_24h": round(obs24),
            "downtime_24h": round(down24),
            "p50_ms": round(p50) if p50 is not None else None,
            "p95_ms": round(p95) if p95 is not None else None,
            "baseline_ms": round(rt.baseline_ms) if rt.baseline_ms is not None else None,
            "incidents_24h": len(incs),
            "mttr_s": round(sum(durs) / len(durs)) if durs else None,
            "last_incident": incs[-1] if incs else None,
            "ongoing_since": (rt.inc or {}).get("start"),
            "verifying": rt.verifying,
            "phase": rt.phase,
            "probe_count": len(rt.samples),
        }
        rt.cache = data
        rt.cache_ts = now
        return data

    def load_info(self) -> dict:
        p = self.cfg.settings.get("probe") or {}
        qps_cap = max(0.2, float(p.get("max_qps") or 2.0))
        conc = max(1, int(p.get("max_concurrency") or 2))
        now = time.time()
        recent = [t for t in self.recent if t > now - 60]
        actual_qps = len(recent) / max(1.0, min(60.0, max(5.0, now - (recent[0] if recent else now))))
        if not recent:
            actual_qps = 0.0
        avg = max(0.05, self.avg_probe)
        throughput = min(qps_cap, conc / avg)
        want = max(10.0, float(p.get("target_refresh") or 120))
        return {
            "concurrency": conc,
            "inflight": self.inflight,
            "qps_cap": round(qps_cap, 2),
            "qps_actual": round(actual_qps, 2),
            "avg_probe_ms": round(avg * 1000),
            "refresh_want": want,
            "refresh_effective": self.eff_interval,
            "capacity": int(throughput * want),
            "throughput": round(throughput, 2),
        }

    # -- 持久化（重启不清零可用率）-------------------------------------------
    def _load_stats(self) -> None:
        try:
            with open(self.stats_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except Exception:
            return
        cutoff = time.time() - 25 * 3600
        for tid, d in (raw.get("targets") or {}).items():
            if not isinstance(d, dict):
                continue
            rt = TargetRuntime(str(tid)[:40])
            for row in d.get("samples") or []:
                try:
                    ts = float(row[0])
                    if ts >= cutoff:
                        rt.samples.append((ts, int(row[1]), row[2], str(row[3])))
                except Exception:
                    continue
            for inc in d.get("incidents") or []:
                if not isinstance(inc, dict) or not inc.get("start"):
                    continue
                if inc.get("end") is None:
                    rt.inc = inc
                else:
                    rt.incidents.append(inc)
            if rt.samples:
                last = rt.samples[-1]
                rt.status = "up" if last[1] else "down"
                if last[3] == "degraded":
                    rt.status = "degraded"
                rt.last_probe = last[0]
                rt.result = {"ts": last[0],
                             "checked_at": datetime.fromtimestamp(last[0]).strftime("%H:%M:%S"),
                             "status": last[3], "avail": bool(last[1]), "latency_ms": last[2],
                             "detail": "沿用重启前的最后一次结果，等待新探测"}
                # 重启时把「进行中」的故障与最后状态对齐，避免显示成永远不结束
                if rt.inc and last[1]:
                    inc = rt.inc
                    inc["end"] = last[0]
                    inc["dur"] = max(0.0, last[0] - float(inc.get("start") or last[0]))
                    rt.incidents.append(inc)
                    rt.inc = None
            self.runtimes[rt.tid] = rt

    def _flush_stats(self, force: bool = False) -> None:
        now = time.time()
        if not force:
            if now - self._last_flush < self.STATS_FLUSH or not self._dirty:
                return
        cutoff = now - 25 * 3600
        payload = {"version": 1, "saved_at": round(now, 1), "targets": {}}
        with self.lock:
            for tid, rt in self.runtimes.items():
                rows = [s for s in rt.samples if s[0] >= cutoff]
                incs = [i for i in rt.incidents if float(i.get("start") or 0) >= cutoff]
                if rt.inc:
                    incs = incs + [rt.inc]        # 进行中的故障也要落盘
                if not rows and not incs:
                    continue
                payload["targets"][tid] = {
                    "samples": [[round(s[0], 1), s[1], s[2], s[3]] for s in rows],
                    "incidents": incs[-40:],
                }
        tmp = self.stats_path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.stats_path), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            atomic_replace(tmp, self.stats_path)
            self._last_flush = now
            self._dirty = False
        except Exception:  # noqa: BLE001
            log_exc("写入统计数据")


class Watchdog(threading.Thread):
    """自监控：定期自检 HTTP 端口与后台线程，发现问题尝试自愈。

    监控系统自己停摆是最危险的状态——没有告警，也没人知道没有告警了。
    这里做三件事：
      1. 每 20 秒访问一次本机 /healthz，连续 3 次失败就重建 HTTP 服务；
      2. 调度线程 / 通知线程意外退出时重新拉起；
      3. 把自检结果暴露到 /api/state，页面顶部会显示「自检异常」。
    """

    TICK = 20.0

    def __init__(self, host: str, port: int, restart):
        super().__init__(name="watchdog", daemon=True)
        self.host, self.port, self.restart = host, port, restart
        self.fails = 0
        self.heals = 0
        self.last_ok = 0.0
        self.last_check = 0.0
        self.detail = "启动自检"
        self.ok = True

    def _http_ok(self) -> bool:
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=4)
            conn.request("GET", "/healthz", headers={"User-Agent": "NetSentinel-Watchdog"})
            resp = conn.getresponse()
            resp.read(64)
            return resp.status == 200
        except Exception:  # noqa: BLE001
            return False
        finally:
            try:
                if conn:
                    conn.close()
            except Exception:  # noqa: BLE001
                pass

    def run(self) -> None:
        while True:
            time.sleep(self.TICK)
            self.last_check = time.time()
            try:
                # 1) 后台线程是否还活着
                if not MON.thread.is_alive() and not MON.stop.is_set():
                    MON.thread = threading.Thread(target=MON._loop, name="scheduler", daemon=True)
                    MON.thread.start()
                    self.heals += 1
                    self.detail = "调度线程已重建"
                    say("WARN", "自监控：调度线程意外退出，已重新拉起")
                if not MON.notifier.is_alive():
                    MON.notifier = type(MON.notifier)(MON.cfg)
                    MON.notifier.start()
                    self.heals += 1
                    self.detail = "通知线程已重建"
                    say("WARN", "自监控：通知线程意外退出，已重新拉起")
                if not MON.converger.is_alive():
                    MON.converger = threading.Thread(target=MON._converge_loop,
                                                     name="converger", daemon=True)
                    MON.converger.start()
                    self.heals += 1

                # 2) HTTP 自检
                if self._http_ok():
                    self.fails = 0
                    self.ok = True
                    self.last_ok = self.last_check
                    self.detail = "正常"
                else:
                    self.fails += 1
                    self.ok = False
                    self.detail = "连续 %d 次自检失败" % self.fails
                    if self.fails >= 3:
                        self.fails = 0
                        self.heals += 1
                        self.detail = "已尝试重建 HTTP 服务"
                        say("ERROR", "自监控：本机接口连续无响应，正在重建 HTTP 服务")
                        try:
                            self.restart()
                            self.detail = "HTTP 服务已重建"
                        except Exception as e:  # noqa: BLE001
                            self.detail = "重建失败：%s" % e
                            log_exc("重建 HTTP 服务")
            except Exception:  # noqa: BLE001
                log_exc("自监控循环")

    def info(self) -> dict:
        return {"ok": self.ok, "fails": self.fails, "heals": self.heals,
                "last_ok": self.last_ok, "last_check": self.last_check,
                "detail": self.detail, "interval": self.TICK}


WATCHDOG = None
PUBLIC_BASE = ""        # 本次运行的实际访问地址（http://ip:port），用于生成心跳上报地址


def _push_url(token: str) -> str:
    base = PUBLIC_BASE.rstrip("/")
    return base + "/api/push/" + token


# --------------------------------------------------------------------------- #
# Flask 应用
# --------------------------------------------------------------------------- #
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024      # 请求体上限，防大包打爆内存
CFG = Config(CONFIG_PATH)
MON = Monitor(CFG)


# --------------------------------------------------------------------------- #
# 安全层：访问控制 / 限流 / CSRF / 安全响应头
# --------------------------------------------------------------------------- #
def hash_password(password: str, iterations: int = 200_000) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iters, salt_hex, dk_hex = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(calc.hex(), dk_hex)
    except Exception:  # noqa: BLE001
        return False


class RateLimiter:
    """滑动窗口计数，按 IP+用途分桶。足够挡住脚本刷接口和暴力猜密码。"""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits: dict[str, deque] = {}

    def allow(self, key: str, limit: int, window: float = 60.0) -> bool:
        if limit <= 0:
            return True
        now = time.time()
        with self.lock:
            dq = self.hits.get(key)
            if dq is None:
                dq = self.hits[key] = deque()
            while dq and now - dq[0] > window:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            if len(self.hits) > 20000:          # 防止被海量来源 IP 撑爆内存
                for k in [k for k, v in list(self.hits.items()) if not v][:5000]:
                    self.hits.pop(k, None)
            return True

    def clear(self, key: str) -> None:
        with self.lock:
            self.hits.pop(key, None)


LIMITER = RateLimiter()
AUTH_FAILS: dict[str, deque] = {}            # IP → 失败时间戳
AUTH_LOCK = threading.Lock()


def client_ip() -> str:
    """默认只信 socket 对端地址。不读 X-Forwarded-For，避免被伪造绕过限流。"""
    return request.remote_addr or "?"


def auth_cfg() -> dict:
    sec = CFG.settings.get("security") or {}
    return sec.get("auth") or {}


def is_banned(ip: str) -> bool:
    sec = CFG.settings.get("security") or {}
    rl = sec.get("rate_limit") or {}
    window = max(1, int(rl.get("ban_minutes") or 10)) * 60
    with AUTH_LOCK:
        dq = AUTH_FAILS.get(ip)
        if not dq:
            return False
        while dq and time.time() - dq[0] > window:
            dq.popleft()
        return len(dq) >= max(1, int(rl.get("ban_after") or 12))


def note_auth_fail(ip: str) -> None:
    with AUTH_LOCK:
        AUTH_FAILS.setdefault(ip, deque()).append(time.time())


def clear_auth_fail(ip: str) -> None:
    with AUTH_LOCK:
        AUTH_FAILS.pop(ip, None)


def check_basic_auth() -> bool:
    a = auth_cfg()
    if not a.get("enabled"):
        return True
    header = request.headers.get("Authorization", "")
    if not header.startswith("Basic "):
        return False
    try:
        raw = base64.b64decode(header[6:], validate=True).decode("utf-8")
    except Exception:  # noqa: BLE001
        return False
    user, _, pwd = raw.partition(":")
    ok_user = hmac.compare_digest(user, (a.get("username") or ""))
    ok_pwd = verify_password(pwd, a.get("password_hash") or "")
    return bool(ok_user and ok_pwd)


def _token_ok(given, expect: str) -> bool:
    """常量时间比较口令，避免逐字符试探出正确值。"""
    a = str(given or "").encode("utf-8", "ignore")
    b = str(expect or "").encode("utf-8", "ignore")
    return bool(b) and hmac.compare_digest(a, b)


def _json_error(msg: str, code: int):
    resp = jsonify({"error": msg})
    resp.status_code = code
    return resp


@app.before_request
def _security_guard():
    sec = CFG.settings.get("security") or {}
    rl = sec.get("rate_limit") or {}
    ip = client_ip()
    path = request.path
    method = request.method.upper()

    # 0) 只暴露必要的入口，其余一律 404（减少攻击面）
    if not (path == "/" or path == "/healthz" or path == "/status" or path == "/metrics"
            or path.startswith("/api/")):
        return _json_error("not found", 404)

    # 1) 认证失败过多次 → 临时封禁
    if is_banned(ip):
        return _json_error("认证失败次数过多，请稍后再试", 429)

    # 2) 访问控制（Basic 认证）
    a = sec.get("auth") or {}
    need_auth = bool(a.get("enabled")) and not (path == "/healthz" and not a.get("protect_healthz"))
    # 心跳上报自带令牌、指标导出可用 token 单独鉴权，都不走 Basic 认证
    if path.startswith("/api/push/"):
        need_auth = False
    if path == "/metrics":
        tok = str((CFG.settings.get("metrics") or {}).get("token") or "")
        if tok and _token_ok(request.args.get("token"), tok):
            need_auth = False
    if need_auth and not check_basic_auth():
        if path != "/healthz":
            note_auth_fail(ip)
        if a.get("enabled") and (a.get("password_hash") or ""):
            resp = _json_error("需要登录", 401)
            resp.headers["WWW-Authenticate"] = f'Basic realm="{a.get("realm") or "NetSentinel"}", charset="UTF-8"'
            return resp
        return _json_error("服务端尚未设置访问密码，请用 --auth 用户名:密码 启动一次", 401)

    if need_auth and path != "/healthz":
        clear_auth_fail(ip)                   # 认证成功，清空失败计数

    # 3) 写请求的跨站防护（浏览器会带 Sec-Fetch-Site，脚本伪造不了）
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        if request.headers.get("Sec-Fetch-Site", "") == "cross-site":
            return _json_error("拒绝跨站请求", 403)

    # 4) 限流：发信/代理测试最敏感，单独收紧
    if rl.get("enabled", True):
        if path.startswith("/api/push/"):
            limit = max(60, int(rl.get("read_per_min") or 240))
            bucket = "push"
        elif path.startswith("/api/notify"):
            limit = int(rl.get("notify_per_min") or 5)
            bucket = "notify"
        elif method in ("GET", "HEAD"):
            limit = int(rl.get("read_per_min") or 240)
            bucket = "read"
        else:
            limit = int(rl.get("write_per_min") or 40)
            bucket = "write"
        if not LIMITER.allow(f"{ip}:{bucket}", limit):
            return _json_error("请求过于频繁，请稍后再试", 429)
    return None


@app.after_request
def _harden_response(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    resp.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    )
    if request.path.startswith("/api/") or request.path == "/healthz":
        resp.headers["Cache-Control"] = "no-store"
    # 目标多了以后 /api/state 会有几十 KB，压一下省内网带宽
    try:
        if (resp.status_code == 200 and not resp.headers.get("Content-Encoding")
                and "gzip" in (request.headers.get("Accept-Encoding") or "").lower()):
            data = resp.get_data()
            if len(data) > 1024:
                resp.set_data(gzip.compress(data, 5))
                resp.headers["Content-Encoding"] = "gzip"
                resp.headers["Content-Length"] = str(len(resp.get_data()))
                resp.headers.add("Vary", "Accept-Encoding")
    except Exception:  # noqa: BLE001
        pass
    return resp


@app.errorhandler(413)
def _too_large(_e):
    return _json_error("请求体过大", 413)


@app.errorhandler(404)
def _not_found(_e):
    return _json_error("not found", 404)


@app.errorhandler(405)
def _bad_method(_e):
    return _json_error("method not allowed", 405)


def public_settings() -> dict:
    """对外输出设置（密钥类字段只返回是否已配置，不回传明文）。"""
    s = copy.deepcopy(CFG.settings)
    n = s.setdefault("notify", copy.deepcopy(NOTIFY_DEFAULTS))
    f = n.setdefault("feishu", {})
    e = n.setdefault("email", {})
    f["app_secret_set"] = bool(f.get("app_secret"))
    f["app_secret"] = ""
    f["proxy"] = mask_proxy(f.get("proxy"))     # 代理里的密码不回传明文
    f["proxy_set"] = bool((CFG.settings.get("notify", {}).get("feishu", {}) or {}).get("proxy"))
    e["password_set"] = bool(e.get("password"))
    e["password"] = ""
    sec = s.setdefault("security", copy.deepcopy(SECURITY_DEFAULTS))
    auth = sec.setdefault("auth", {})
    auth["password_set"] = bool(auth.get("password_hash"))
    auth["password_hash"] = ""
    appc = s.setdefault("app", copy.deepcopy(APP_DEFAULTS))
    appc["tray"] = TRAY is not None
    if TRAY is not None:                       # 以注册表实际状态为准，避免显示与实际不符
        appc["autostart"] = TRAY.autostart_state()
    appc["log_size"] = LOG.file_size()
    appc["log_total"] = LOG.total
    return s


def snapshot() -> dict:
    now = time.time()
    items = []
    counts = {"up": 0, "degraded": 0, "down": 0, "paused": 0, "pending": 0, "maintenance": 0}
    if CFG.need_save:
        with CFG.lock:
            CFG.save()

    hist_len = max(10, int(CFG.settings.get("history_len") or 60))
    eff = MON.eff_interval
    stale_after = max(90.0, eff * 2.5)
    up_weight = 0.0
    obs_weight = 0.0
    next_due = None
    groups: dict = {}

    with MON.lock:
        runtimes = dict(MON.runtimes)

    for t in list(CFG.targets):
        enabled = t.get("enabled", True)
        rt = runtimes.get(t["id"])
        st = (rt.result if rt else {}) or {}
        until = maint_until(t)
        m_on = bool(enabled and until > now)
        stats = MON.stats_for(rt, eff, now) if (rt and enabled) else {}
        if not enabled:
            status = "paused"
        elif m_on:
            status = "maintenance"
        elif rt and rt.status not in ("pending", "maintenance"):
            status = rt.status
        else:
            status = "pending"
        counts[status if status in counts else "pending"] += 1
        if enabled and rt and not rt.inflight and rt.next_due:
            next_due = rt.next_due if next_due is None else min(next_due, rt.next_due)
        if enabled and stats.get("uptime_1h") is not None:
            up_weight += stats["uptime_1h"] * stats["observed_1h"]
            obs_weight += stats["observed_1h"]

        hist = [(s[3] if s[3] in ("up", "degraded", "down") else ("maint" if s[3] == "maint" else "down"))
                for s in (rt.samples if rt else [])][-hist_len:]

        gname = str(t.get("group") or "").strip()
        if gname:
            g = groups.get(gname)
            if g is None:
                meta = (CFG.settings.get("group_defs") or {}).get(gname) or {}
                g = groups[gname] = {"name": gname, "total": 0, "up": 0, "degraded": 0, "down": 0,
                                     "paused": 0, "pending": 0, "maintenance": 0,
                                     "note": meta.get("note") or "", "color": meta.get("color") or "",
                                     "_up": 0.0, "_obs": 0.0}
            g["total"] += 1
            g[status if status in g else "pending"] += 1
            if stats.get("uptime_1h") is not None:
                g["_up"] += stats["uptime_1h"] * stats["observed_1h"]
                g["_obs"] += stats["observed_1h"]

        items.append({
            "id": t["id"],
            "name": t.get("name") or t.get("address"),
            "address": t.get("address"),
            "type": t.get("type", "auto"),
            "note": t.get("note", ""),
            "group": gname,
            "enabled": enabled,
            "status": status,
            "maint_until": until if m_on else 0,
            "in_maint": m_on,
            "expect": t.get("expect", ""),
            "keyword": t.get("keyword", ""),
            "interval": t.get("interval"),
            "verifying": stats.get("verifying") if enabled and not m_on else None,
            "phase": stats.get("phase"),
            "latency_ms": st.get("latency_ms"),
            "http_status": st.get("http_status"),
            "detail": st.get("detail"),
            "error": st.get("error"),
            "checked_at": st.get("checked_at"),
            "ts": st.get("ts"),
            "uptime": stats.get("uptime_24h"),
            "uptime_1h": stats.get("uptime_1h"),
            "uptime_24h": stats.get("uptime_24h"),
            "downtime_24h": stats.get("downtime_24h"),
            "p50_ms": stats.get("p50_ms"),
            "p95_ms": stats.get("p95_ms"),
            "incidents_24h": stats.get("incidents_24h"),
            "mttr_s": stats.get("mttr_s"),
            "ongoing_since": stats.get("ongoing_since"),
            "history": hist,
            "stale": bool(enabled and not m_on and (not st.get("ts") or now - st.get("ts") > stale_after)),
            "diagnosis": st.get("diagnosis") if status in ("degraded", "down") else None,
        })

    for g in groups.values():
        g["uptime_1h"] = round(g["_up"] / g["_obs"], 2) if g["_obs"] > 0 else None
        g.pop("_up", None)
        g.pop("_obs", None)

    total = len(items)
    active = total - counts["paused"]
    if counts["down"]:
        level = "down"
    elif counts["degraded"]:
        level = "degraded"
    elif counts["pending"] and active and counts["pending"] == active - counts["maintenance"]:
        level = "pending"
    else:
        level = "ok"

    availability = round(up_weight / obs_weight, 2) if obs_weight > 0 else None
    load = MON.load_info()
    mstate = maint_state()

    recent = list(MON.incidents)[-8:]
    recent.sort(key=lambda i: i.get("start") or 0, reverse=True)

    return {
        "now": now,
        "version": APP_VERSION,
        "level": level,
        "summary": {"total": total, "active": active, **counts},
        "availability_1h": availability,
        "settings": public_settings(),
        "notify_status": {"last": MON.notifier.last, "sent": MON.notifier.sent_count,
                          "queue": MON.notifier.q.qsize(),
                          "converged": getattr(MON, "suppressed", 0)},
        "next_check_in": max(0, round(next_due - now)) if (active and next_due) else None,
        "interval": round(eff),
        "load": load,
        "incidents": recent,
        "targets": items,
        "groups": sorted(groups.values(), key=lambda g: g["name"]),
        "group_defs": CFG.settings.get("group_defs") or {},
        "maintenance": mstate,
        "watchdog": WATCHDOG.info() if WATCHDOG is not None else None,
        "guard": _guard_info(),
        "status_page": {"enabled": bool((CFG.settings.get("status_page") or {}).get("enabled"))},
    }


def _guard_info() -> dict:
    """读取守护进程写的状态（guard.py 在每次重启后更新）。"""
    try:
        with open(os.path.join(DATA_DIR, "guard.json"), "r", encoding="utf-8") as f:
            d = json.load(f)
        return {"running": True, "restarts": int(d.get("restarts") or 0),
                "last_restart": d.get("last_restart"), "pid": d.get("pid")}
    except Exception:  # noqa: BLE001
        return {"running": False, "restarts": 0, "last_restart": None, "pid": None}


@app.get("/")
def index():
    with open(INDEX_PATH, "r", encoding="utf-8") as f:
        html = f.read()
    resp = Response(html, mimetype="text/html; charset=utf-8")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True, "time": datetime.now().isoformat(timespec="seconds")})


@app.get("/api/state")
def api_state():
    return jsonify(snapshot())


@app.post("/api/targets")
def api_add():
    body = request.get_json(silent=True) or {}
    address = (body.get("address") or "").strip()
    ttype = (body.get("type") or "auto").lower()
    if ttype not in ("auto", "http", "tcp", "icmp", "dns", "push"):
        ttype = "auto"
    name = (body.get("name") or "").strip()
    note = (body.get("note") or "").strip()
    group = (body.get("group") or "").strip()
    if len(group) > 24:
        return jsonify({"error": "分组名最多 24 个字符"}), 400
    expect = (body.get("expect") or "").strip()[:120]
    keyword = (body.get("keyword") or "").strip()[:80]
    if ttype == "push":                       # 被动心跳：地址就是令牌，由系统生成
        address = secrets.token_hex(9)
        name = name or ("心跳任务 " + address[:6])
    if not address:
        return jsonify({"error": "请填写 IP 或域名"}), 400
    if len(address) > 200 or len(name) > 60 or len(note) > 200:
        return jsonify({"error": "内容过长"}), 400
    if expect:
        for ip in split_list(expect):
            try:
                validate_host(ip)
            except ValueError as e:
                return jsonify({"error": "期望解析值不正确：%s" % e}), 400
    try:
        parse_target({"address": address, "type": ttype})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    with CFG.lock:
        if len(CFG.targets) >= 200:
            return jsonify({"error": "监控目标已达上限（200）"}), 400
        target = {"id": uuid.uuid4().hex[:10], "name": name, "address": address,
                  "type": ttype, "note": note, "group": group,
                  "expect": expect if ttype == "dns" else "",
                  "keyword": keyword if ttype in ("http", "auto") else "",
                  "interval": max(30, min(86400, int(body.get("interval") or 300))) if ttype == "push" else None,
                  "grace": max(10, min(3600, int(body.get("grace") or 60))) if ttype == "push" else None,
                  "enabled": True, "maint_until": 0}
        CFG.targets.append(target)
        CFG.save()
    MON.schedule_now(target["id"])       # 交给调度线程，仍保持串行
    say("INFO", "新增目标：%s（%s）" % (name, address))
    audit("新增目标", name,
          ("心跳目标" if ttype == "push" else address) + ((" · " + group) if group else ""))
    resp = {"ok": True, "id": target["id"]}
    if ttype == "push":
        resp["push_url"] = _push_url(target["address"])
        resp["push_hint"] = "让任务执行完调用这个地址即可（GET/POST 都行，不需要登录）"
    return jsonify(resp)


@app.patch("/api/targets/<tid>")
def api_update(tid):
    """编辑目标：新增时能填的每一项，事后都能改（含地址与探测方式）。"""
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "请求格式不正确"}), 400
    push_url = None
    changed = []
    addr_changed = False
    with CFG.lock:
        t = CFG.find(tid)
        if not t:
            return jsonify({"error": "目标不存在"}), 404
        old_type = str(t.get("type") or "auto").lower()
        old_addr = str(t.get("address") or "")

        # 1) 探测方式 + 地址：两者互相依赖，一起判定
        new_type = str(body.get("type") or old_type).lower()
        if new_type not in ("auto", "http", "tcp", "icmp", "dns", "push"):
            return jsonify({"error": "不支持的探测方式"}), 400
        new_addr = str(body.get("address") if "address" in body else old_addr).strip()
        if new_type == "push":
            # 心跳地址是系统令牌：从别的类型切过来、或显式点「重新生成」时才换新的
            if old_type != "push" or body.get("regen_token") or \
                    not re.match(r"^[A-Za-z0-9_-]{8,48}$", new_addr):
                new_addr = secrets.token_hex(9)
                push_url = _push_url(new_addr)
        elif not new_addr:
            return jsonify({"error": "请填写 IP 或域名"}), 400
        if new_type != "push" and old_type == "push" and new_addr == old_addr:
            return jsonify({"error": "心跳令牌不能当作探测地址，请填写新的 IP 或域名"}), 400
        if len(new_addr) > 200:
            return jsonify({"error": "地址过长（最多 200 字符）"}), 400
        try:
            parse_target({"address": new_addr, "type": new_type})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        if new_type != old_type:
            t["type"] = new_type
            changed.append("探测方式")
        if new_addr != old_addr:
            t["address"] = new_addr
            changed.append("地址")
        addr_changed = (new_type != old_type) or (new_addr != old_addr)

        # 2) 名称 / 分组 / 备注
        if "name" in body:
            nm = str(body["name"] or "").strip()[:60]
            if nm != (t.get("name") or ""):
                t["name"] = nm
                changed.append("名称")
        if "group" in body:
            gp = str(body["group"] or "").strip()
            if len(gp) > 24:
                return jsonify({"error": "分组名最多 24 个字符"}), 400
            if gp != (t.get("group") or ""):
                t["group"] = gp
                changed.append("分组")
        if "note" in body:
            nt = str(body["note"] or "").strip()[:200]
            if nt != (t.get("note") or ""):
                t["note"] = nt
                changed.append("备注")

        # 3) 期望解析值（仅 DNS）、内容断言（仅 HTTP）
        exp = str(body.get("expect") or "").strip()[:120] if "expect" in body else t.get("expect") or ""
        if exp and new_type != "dns":
            exp = ""
        if exp:
            for ip in split_list(exp):
                try:
                    validate_host(ip)
                except ValueError as e:
                    return jsonify({"error": "期望解析值不正确：%s" % e}), 400
        if (t.get("expect") or "") != (exp if new_type == "dns" else ""):
            changed.append("期望解析值")
        t["expect"] = exp if new_type == "dns" else ""

        kwd = str(body.get("keyword") or "").strip()[:80] if "keyword" in body else t.get("keyword") or ""
        if new_type not in ("http", "auto"):
            kwd = ""
        if (t.get("keyword") or "") != kwd:
            changed.append("内容断言")
        t["keyword"] = kwd

        # 4) 心跳间隔与宽限（仅 push）
        if new_type == "push":
            try:
                iv = max(30, min(86400, int(body.get("interval", t.get("interval") or 300))))
            except (TypeError, ValueError):
                iv = 300
            try:
                gr = max(10, min(3600, int(body.get("grace", t.get("grace") or 60))))
            except (TypeError, ValueError):
                gr = 60
            if iv != (t.get("interval") or 300):
                changed.append("上报间隔")
            t["interval"], t["grace"] = iv, gr
        else:
            t["interval"], t["grace"] = None, None

        # 5) 启用状态与维护窗口
        if "enabled" in body:
            en = bool(body["enabled"])
            if en != bool(t.get("enabled", True)):
                changed.append("启用状态")
            t["enabled"] = en
        if "maint_until" in body:
            try:
                t["maint_until"] = max(0.0, float(body["maint_until"] or 0))
                changed.append("维护窗口")
            except (TypeError, ValueError):
                return jsonify({"error": "维护时间不正确"}), 400

        CFG.save()

    # 锁外操作运行时：改地址要重置旧曲线，改了就要尽快按新配置探一次
    if addr_changed:
        MON.reset_target(tid)
    if not t.get("enabled", True):
        MON.forget(tid)
    elif addr_changed or body.get("enabled") is True:
        MON.schedule_now(tid)

    name = t.get("name") or t.get("address") or ""
    if changed:
        detail = "、".join(changed)
        if addr_changed:
            detail += ((" → " if detail else "") +
                       ("心跳令牌已重置" if new_type == "push" else new_addr))
        say("INFO", "修改目标：%s（%s）" % (name, detail))
        audit("编辑目标", name, detail)
    resp = {"ok": True, "changed": changed}
    if push_url:
        resp["push_url"] = push_url
        resp["push_hint"] = "让任务执行完调用这个地址即可（旧地址已失效）"
    return jsonify(resp)



@app.delete("/api/targets/<tid>")
def api_delete(tid):
    with CFG.lock:
        t = CFG.find(tid)
        if not t:
            return jsonify({"error": "目标不存在"}), 404
        CFG.targets.remove(t)
        CFG.save()
    MON.forget(tid)
    say("INFO", "删除目标：%s" % (t.get("name") or t.get("address")))
    audit("删除目标", t.get("name") or "", t.get("address") or "")
    return jsonify({"ok": True})


@app.post("/api/targets/order")
def api_order():
    body = request.get_json(silent=True) or {}
    raw_ids = body.get("ids") or []
    if not isinstance(raw_ids, list) or not raw_ids:
        return jsonify({"error": "缺少排序列表"}), 400
    if len(raw_ids) > 1000:
        return jsonify({"error": "排序列表过长"}), 400
    ids = [str(i)[:40] for i in raw_ids]
    with CFG.lock:
        mapping = {t["id"]: t for t in CFG.targets}
        ordered = [mapping[i] for i in ids if i in mapping]
        ordered += [t for t in CFG.targets if t["id"] not in ids]
        CFG.targets[:] = ordered
        CFG.save()
    audit("调整顺序", "", "共 %d 个目标" % len(ordered))
    return jsonify({"ok": True})


@app.get("/api/groups")
def api_groups():
    """分组清单：目标上出现过的组 + 已定义但暂时没成员的组。"""
    defs = CFG.settings.get("group_defs") or {}
    rows = {}
    for t in CFG.targets:
        g = str(t.get("group") or "").strip()
        d = rows.setdefault(g, {"name": g, "total": 0, "enabled": 0})
        d["total"] += 1
        if t.get("enabled", True):
            d["enabled"] += 1
    for g in defs:
        rows.setdefault(g, {"name": g, "total": 0, "enabled": 0})
    items = []
    for g, d in rows.items():
        if not g:
            continue
        meta = defs.get(g) or {}
        d.update({"note": meta.get("note") or "", "color": meta.get("color") or "",
                  "defined": g in defs})
        items.append(d)
    items.sort(key=lambda x: (-x["total"], x["name"]))
    return jsonify({"items": items})


@app.post("/api/groups")
def api_group_save():
    """新建 / 编辑分组定义；改名时组内目标与维护窗口一起迁到新名字。"""
    body = request.get_json(silent=True) or {}
    old = str(body.get("old") or "").strip()[:24]
    name = str(body.get("name") or "").strip()
    if len(name) > 24:
        return jsonify({"error": "分组名最多 24 个字符"}), 400
    note = str(body.get("note") or "").strip()[:200]
    color = str(body.get("color") or "").strip()
    if not name:
        return jsonify({"error": "分组名称不能为空"}), 400
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        return jsonify({"error": "分组名称不能包含控制字符"}), 400
    if color and not re.match(r"^#[0-9a-fA-F]{6}$", color):
        return jsonify({"error": "颜色格式应为 #RRGGBB"}), 400
    with CFG.lock:
        defs = CFG.settings.setdefault("group_defs", {})
        taken = set(defs.keys()) | {str(t.get("group") or "").strip() for t in CFG.targets}
        renamed = 0
        if old and old != name:
            if name in taken:
                return jsonify({"error": "已存在同名分组「%s」" % name}), 400
            for t in CFG.targets:
                if str(t.get("group") or "").strip() == old:
                    t["group"] = name
                    renamed += 1
            m = CFG.settings.setdefault("maintenance", {"all_until": 0, "groups": {}, "note": ""})
            mg = m.setdefault("groups", {})
            if old in mg:
                mg[name] = mg.pop(old)
            defs.pop(old, None)
        elif not old and name in taken:
            return jsonify({"error": "已存在同名分组「%s」" % name}), 400
        defs[name] = {"note": note, "color": color}
        CFG.save()
    if old and old != name:
        say("INFO", "分组改名：%s → %s（%d 个目标）" % (old, name, renamed))
        audit("分组改名", name, "%s → %s · %d 个目标" % (old, name, renamed))
    else:
        say("INFO", "保存分组：%s" % name)
        audit("新建分组" if not old else "编辑分组", name, note)
    return jsonify({"ok": True, "renamed": renamed})


@app.post("/api/groups/delete")
def api_group_delete():
    """删除分组定义：mode=keep 目标转为未分组，mode=purge 连目标一起删。"""
    body = request.get_json(silent=True) or {}
    name = str(body.get("name") or "").strip()
    mode = str(body.get("mode") or "keep").strip()
    if not name:
        return jsonify({"error": "请指定分组"}), 400
    if mode not in ("keep", "purge"):
        return jsonify({"error": "不支持的处理方式"}), 400
    with CFG.lock:
        rows = [t for t in CFG.targets if str(t.get("group") or "").strip() == name]
        ids = [t["id"] for t in rows]
        if mode == "purge":
            CFG.targets[:] = [t for t in CFG.targets if t["id"] not in set(ids)]
        else:
            for t in rows:
                t["group"] = ""
        m = CFG.settings.setdefault("maintenance", {"all_until": 0, "groups": {}, "note": ""})
        m.setdefault("groups", {}).pop(name, None)
        (CFG.settings.setdefault("group_defs", {})).pop(name, None)
        CFG.save()
    for tid in ids:
        MON.forget(tid)
    say("INFO", "%s分组：%s（%d 个目标）" % ("删除" if mode == "purge" else "解散", name, len(ids)))
    audit("删除分组" if mode == "purge" else "解散分组", name,
          "%d 个目标%s" % (len(ids), "已一并删除" if mode == "purge" else "转为未分组"))
    return jsonify({"ok": True, "count": len(ids)})


@app.post("/api/groups/action")
def api_group_action():
    """分组级批量操作：暂停 / 启用 / 维护 / 结束维护。"""
    body = request.get_json(silent=True) or {}
    name = str(body.get("group") or "").strip()
    act = str(body.get("action") or "").strip()
    if not name:
        return jsonify({"error": "请指定分组"}), 400
    if act not in ("pause", "resume", "maintain", "unmaintain"):
        return jsonify({"error": "不支持的操作"}), 400
    now = time.time()
    with CFG.lock:
        rows = [t for t in CFG.targets if str(t.get("group") or "").strip() == name]
        if not rows:
            return jsonify({"error": "该分组下没有目标"}), 404
        if act in ("pause", "resume"):
            for t in rows:
                t["enabled"] = (act == "resume")
                if act == "pause":
                    MON.forget(t["id"])
        else:
            minutes = max(0, min(10080, int(body.get("minutes") or 60)))
            until = 0 if act == "unmaintain" else (now + minutes * 60 if minutes else now + 86400)
            m = CFG.settings.setdefault("maintenance", {"all_until": 0, "groups": {}, "note": ""})
            groups = m.setdefault("groups", {})
            if act == "unmaintain":
                groups.pop(name, None)
                for t in rows:
                    t["maint_until"] = 0
            else:
                groups[name] = until
            CFG.save()
    MON.wake.set()
    label = {"pause": "整组暂停", "resume": "整组启用",
             "maintain": "整组进入维护", "unmaintain": "整组结束维护"}[act]
    say("INFO", "%s：%s（%d 个目标）" % (label, name, len(rows)))
    audit(label, name, "%d 个目标" % len(rows))
    return jsonify({"ok": True, "count": len(rows)})


@app.post("/api/maintenance")
def api_maintenance():
    """维护窗口：scope=all / group / target，minutes=0 表示直到手动结束。"""
    body = request.get_json(silent=True) or {}
    scope = str(body.get("scope") or "target")
    key = str(body.get("key") or "").strip()
    note = str(body.get("note") or "").strip()[:120]
    try:
        minutes = int(body.get("minutes", 60))
    except (TypeError, ValueError):
        minutes = 60
    minutes = max(0, min(10080, minutes))
    off = bool(body.get("off"))
    now = time.time()
    m = CFG.settings.setdefault("maintenance", {"all_until": 0, "groups": {}, "note": ""})
    until = 0 if off else (now + minutes * 60 if minutes else now + 86400)

    with CFG.lock:
        if scope == "all":
            m["all_until"] = until
            m["note"] = "" if off else note
            if not off:
                for t in CFG.targets:
                    t["maint_until"] = 0        # 全局维护时不重复记在目标上
        elif scope == "group":
            if not key:
                return jsonify({"error": "请指定分组"}), 400
            groups = m.setdefault("groups", {})
            if off:
                groups.pop(key, None)
            else:
                groups[key] = until
            for t in CFG.targets:
                if str(t.get("group") or "").strip() == key:
                    t["maint_until"] = 0
        else:
            t = CFG.find(key)
            if not t:
                return jsonify({"error": "目标不存在"}), 404
            t["maint_until"] = until
        CFG.save()
    MON.wake.set()
    who = {"all": "全部目标", "group": "分组 " + key,
           "target": (t.get("name") or key) if scope == "target" else key}[scope]
    if off:
        say("INFO", "结束维护：%s" % who)
        audit("结束维护", who, "")
    else:
        tip = ("%d 分钟" % minutes) if minutes else "直到手动结束"
        say("INFO", "进入维护：%s（%s）" % (who, tip))
        audit("进入维护", who, tip + ((" · " + note) if note else ""))
    return jsonify({"ok": True, "until": until})


@app.get("/api/export/targets.csv")
def api_export_csv():
    """导出目标清单为 CSV（Excel 可直接打开，导入也认这个格式）。"""
    import csv
    import io as _io

    def cell(v) -> str:
        """防 CSV 公式注入：以 = + - @ 开头的单元格会被 Excel 当公式执行。"""
        s = str(v or "")
        if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    buf = _io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["name", "address", "type", "group", "note", "expect", "keyword", "enabled"])
    with CFG.lock:
        rows = list(CFG.targets)
    for t in rows:
        w.writerow([cell(t.get("name")), cell(t.get("address")), t.get("type") or "auto",
                    cell(t.get("group")), cell(t.get("note")), cell(t.get("expect")),
                    cell(t.get("keyword")), "1" if t.get("enabled", True) else "0"])
    data = "\ufeff" + buf.getvalue()          # BOM：Excel 打开不乱码
    audit("导出目标", "", "%d 条" % len(rows))
    return Response(data, mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=netsentinel-targets.csv"})


@app.get("/api/export/backup.json")
def api_export_backup():
    """整包备份：目标 + 设置（密钥类字段会被清空，避免备份文件泄露口令）。"""
    with CFG.lock:
        settings = copy.deepcopy(CFG.settings)
        targets = copy.deepcopy(CFG.targets)
    n = settings.setdefault("notify", {})
    (n.get("feishu") or {})["app_secret"] = ""
    (n.get("email") or {})["password"] = ""
    (n.get("feishu") or {})["proxy"] = ""
    sec = settings.setdefault("security", {})
    (sec.get("auth") or {}).pop("password_hash", None)
    (settings.get("status_page") or {}).pop("token", None)
    (settings.get("metrics") or {}).pop("token", None)
    payload = {"version": 2, "exported_at": datetime.now().isoformat(timespec="seconds"),
               "targets": targets, "settings": settings,
               "notice": "为安全起见，飞书 App Secret / 邮箱授权码 / 访问口令 / 代理密码未包含在备份中"}
    audit("导出备份", "", "%d 个目标" % len(targets))
    return Response(json.dumps(payload, ensure_ascii=False, indent=2),
                    mimetype="application/json", headers={
                        "Content-Disposition": "attachment; filename=netsentinel-backup.json"})


@app.post("/api/import")
def api_import():
    """批量导入：CSV 文本（name,address,type,group,note）或备份 JSON 里的 targets。"""
    body = request.get_json(silent=True) or {}
    raw = body.get("csv") or ""
    rows = body.get("targets")
    replace = bool(body.get("replace"))
    incoming = []
    if isinstance(rows, list):
        for r in rows[:500]:
            if not isinstance(r, dict) or not (r.get("address") or "").strip():
                continue
            incoming.append({"name": (r.get("name") or "").strip(),
                             "address": str(r.get("address")).strip(),
                             "type": (r.get("type") or "auto").lower(),
                             "group": (r.get("group") or "").strip()[:24],
                             "note": (r.get("note") or "").strip()[:200],
                             "expect": (r.get("expect") or "").strip()[:120],
                             "keyword": (r.get("keyword") or "").strip()[:80],
                             "enabled": bool(r.get("enabled", True))})
    elif raw:
        import csv
        import io as _io
        text = raw.replace("\r\n", "\n").replace("\r", "\n")
        try:
            dialect = csv.Sniffer().sniff(text[:2048], delimiters=",;\t")
        except Exception:  # noqa: BLE001
            dialect = csv.excel
        for i, row in enumerate(csv.reader(_io.StringIO(text), dialect)):
            cells = [c.strip() for c in row]
            # 回灌自己导出的文件时，去掉防公式注入加的前导单引号
            cells = [c[1:] if c[:2] in ("'=", "'+", "'-", "'@") else c for c in cells]
            if not any(cells):
                continue
            if i == 0 and cells[0].lower() in ("name", "名称", "名字"):
                continue                        # 表头
            if len(cells) < 2:                  # 只有一列时按“地址”处理
                cells = [""] + cells
            incoming.append({"name": cells[0], "address": cells[1],
                             "type": (cells[2] if len(cells) > 2 else "auto") or "auto",
                             "group": (cells[3] if len(cells) > 3 else "")[:24],
                             "note": (cells[4] if len(cells) > 4 else "")[:200],
                             "expect": (cells[5] if len(cells) > 5 else "")[:120],
                             "keyword": (cells[6] if len(cells) > 6 else "")[:80],
                             "enabled": (cells[7] if len(cells) > 7 else "1") not in ("0", "false", "off", "否")})
    else:
        return jsonify({"error": "没有可导入的内容"}), 400

    added, skipped, failed = 0, 0, []
    with CFG.lock:
        exist = {(t.get("address") or "").lower() for t in CFG.targets}
        if replace:
            CFG.targets[:] = []
            exist = set()
        for r in incoming:
            addr = r["address"]
            ttype = r["type"] if r["type"] in ("auto", "http", "tcp", "icmp", "dns") else "auto"
            if not addr or len(addr) > 200:
                failed.append("%s（地址为空或过长）" % (addr or "-"))
                continue
            if addr.lower() in exist:
                skipped += 1
                continue
            try:
                parse_target({"address": addr, "type": ttype})
            except ValueError as e:
                failed.append("%s（%s）" % (addr, e))
                continue
            if len(CFG.targets) >= 200:
                failed.append("%s（已达 200 个上限）" % addr)
                break
            CFG.targets.append({"id": uuid.uuid4().hex[:10],
                                "name": r["name"] or addr, "address": addr, "type": ttype,
                                "note": r["note"], "group": r["group"], "expect": r["expect"],
                                "keyword": r["keyword"], "enabled": r["enabled"],
                                "maint_until": 0})
            exist.add(addr.lower())
            added += 1
        if added:
            CFG.save()
    if added:
        MON.run_all()
    say("INFO", "批量导入：新增 %d 个，跳过重复 %d 个，失败 %d 个" % (added, skipped, len(failed)))
    audit("批量导入", "", "新增 %d / 跳过 %d / 失败 %d" % (added, skipped, len(failed)))
    return jsonify({"ok": True, "added": added, "skipped": skipped, "failed": failed[:20]})


@app.get("/api/audit")
def api_audit():
    """操作审计：谁在什么时候改了什么。"""
    try:
        limit = int(request.args.get("limit") or 200)
    except (TypeError, ValueError):
        limit = 200
    return jsonify({"items": AUDIT.tail(max(20, min(800, limit)), request.args.get("action") or ""),
                    "size": AUDIT.file_size()})


@app.post("/api/audit/clear")
def api_audit_clear():
    AUDIT.clear()
    AUDIT.add("清空审计", "", "", client_ip())
    return jsonify({"ok": True})


@app.get("/metrics")
def metrics():
    """Prometheus 文本格式的指标导出（只读，可选 token 保护）。"""
    tok = str((CFG.settings.get("metrics") or {}).get("token") or "")
    if tok and not _token_ok(request.args.get("token"), tok):
        return _json_error("token 不正确", 401)
    now = time.time()
    s = snapshot()
    lines = ["# HELP netsentinel_up 1 表示目标当前可用", "# TYPE netsentinel_up gauge"]
    for t in s["targets"]:
        labels = 'name="%s",address="%s",group="%s"' % (
            _lbl(t["name"]), _lbl(t["address"]), _lbl(t.get("group") or ""))
        st = t["status"]
        up = 1 if st in ("up", "degraded") else 0
        lines.append("netsentinel_up{%s} %d" % (labels, up))
        lines.append('netsentinel_status{%s,state="%s"} 1' % (labels, st))
        if t.get("latency_ms") is not None:
            lines.append("netsentinel_latency_ms{%s} %d" % (labels, int(t["latency_ms"])))
        if t.get("uptime_24h") is not None:
            lines.append("netsentinel_uptime_24h_percent{%s} %.2f" % (labels, t["uptime_24h"]))
    lines.append("# HELP netsentinel_summary 各状态目标数")
    for k, v in s["summary"].items():
        lines.append('netsentinel_summary{state="%s"} %d' % (k, v))
    lines.append("netsentinel_scrape_time %d" % int(now))
    return Response("\n".join(lines) + "\n", mimetype="text/plain; version=0.0.4; charset=utf-8")


def _lbl(v) -> str:
    return str(v or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


@app.get("/api/public-status")
def api_public_status():
    """只读状态页的数据源：不含备注、不含排查命令、不含配置。"""
    sp = CFG.settings.get("status_page") or {}
    if not sp.get("enabled"):
        return jsonify({"error": "状态页未开启"}), 404
    tok = str(sp.get("token") or "")
    if tok and not _token_ok(request.args.get("key"), tok):
        return jsonify({"error": "需要访问口令"}), 401
    now = time.time()
    s = snapshot()
    rows = []
    for t in s["targets"]:
        rows.append({"name": t["name"],
                     "address": t["address"] if sp.get("show_address", True) else "",
                     "group": t.get("group") or "",
                     "status": t["status"],
                     "latency_ms": t.get("latency_ms"),
                     "uptime_24h": t.get("uptime_24h"),
                     "checked_at": t.get("checked_at"),
                     "maint_until": t.get("maint_until") or 0})
    return jsonify({"now": now, "level": s["level"], "summary": s["summary"],
                    "availability_1h": s["availability_1h"],
                    "maintenance": s["maintenance"], "targets": rows,
                    "updated_at": now})


@app.get("/status")
def status_page():
    """对内公示 / 大屏用的只读页面。"""
    sp = CFG.settings.get("status_page") or {}
    if not sp.get("enabled"):
        return Response("<h3 style='font-family:sans-serif;padding:40px'>状态页未开启</h3>",
                        mimetype="text/html; charset=utf-8", status=404)
    tok = str(sp.get("token") or "")
    if tok:
        given = request.args.get("key") or ""
        if not _token_ok(given, tok):
            return Response("<h3 style='font-family:sans-serif;padding:40px'>"
                            "需要访问口令：请在地址后加 ?key=你的口令</h3>",
                            mimetype="text/html; charset=utf-8", status=401)
    with open(os.path.join(BASE_DIR, "web", "status.html"), "r", encoding="utf-8") as f:
        html = f.read()
    resp = Response(html, mimetype="text/html; charset=utf-8")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.route("/api/push/<token>", methods=["GET", "POST"])
def api_push(token):
    """被动心跳上报入口：脚本跑完调一下这里即可，不需要登录。"""
    token = re.sub(r"[^A-Za-z0-9_-]", "", str(token))[:48]
    if not token:
        return jsonify({"ok": False, "error": "token 不正确"}), 400
    ok = MON.mark_push(token)
    if not ok:
        return jsonify({"ok": False, "error": "未知的心跳标识"}), 404
    return jsonify({"ok": True, "time": datetime.now().isoformat(timespec="seconds")})


@app.post("/api/targets/<tid>/check")
def api_check(tid):
    if not CFG.find(tid):
        return jsonify({"error": "目标不存在"}), 404
    MON.check_one(tid)
    return jsonify({"ok": True, "queued": True})


@app.get("/api/targets/<tid>/detail")
def api_target_detail(tid):
    """单目标可用性详情：24h 时间线、延迟分位、故障事件。"""
    t = CFG.find(tid)
    if not t:
        return jsonify({"error": "目标不存在"}), 404
    now = time.time()
    eff = max(10.0, MON.eff_interval)
    with MON.lock:
        rt = MON.runtimes.get(tid)
        samples = list(rt.samples) if rt else []
        incs = list(rt.incidents) if rt else []
    if rt and rt.inc:
        incs = incs + [rt.inc]
    stats = MON.stats_for(rt, eff, now) if rt else {}

    # 降采样到约 180 个点，前端画 24h 时间线不卡
    pts = []
    if samples:
        step = max(1, len(samples) // 180)
        for s in samples[::step]:
            pts.append([round(s[0]), 1 if s[1] else 0, s[2], s[3]])
        if samples[-1] is not pts:
            last = samples[-1]
            if not pts or pts[-1][0] != round(last[0]):
                pts.append([round(last[0]), 1 if last[1] else 0, last[2], last[3]])

    incs = [i for i in incs if float(i.get("start") or 0) >= now - 7 * 86400]
    incs.sort(key=lambda i: i.get("start") or 0, reverse=True)
    return jsonify({
        "id": tid,
        "name": t.get("name") or t.get("address"),
        "address": t.get("address"),
        "group": t.get("group") or "",
        "type": t.get("type") or "auto",
        "now": now,
        "interval": round(eff),
        "stats": stats,
        "samples": pts,
        "daily_7": MON.history_for(tid, 7),
        "daily_30": MON.history_for(tid, 30),
        "incidents": incs[:30],
    })


@app.get("/api/settings")
def api_get_settings():
    return jsonify({"settings": public_settings(),
                    "notify_status": {"last": MON.notifier.last, "sent": MON.notifier.sent_count}})


@app.put("/api/settings")
def api_settings():
    body = request.get_json(silent=True) or {}
    s = CFG.settings

    def clamp(key, lo, hi, cast=float):
        if key in body:
            try:
                s[key] = max(lo, min(hi, cast(body[key])))
            except (TypeError, ValueError):
                pass

    clamp("interval", 30, 3600, int)
    clamp("timeout", 1, 60, float)
    clamp("slow_ms", 100, 60000, int)
    clamp("history_len", 10, 200, int)
    if "verify_tls" in body:
        s["verify_tls"] = bool(body["verify_tls"])

    if isinstance(body.get("probe"), dict):
        p = s.setdefault("probe", copy.deepcopy(DEFAULT_SETTINGS["probe"]))
        src = body["probe"]
        for key, lo, hi, cast in (
            ("target_refresh", 15, 1800, float),
            ("max_concurrency", 1, 8, int),
            ("max_qps", 0.2, 20.0, float),
            ("confirm_gap", 1, 30, float),
            ("confirm_need", 1, 6, int),
            ("recover_need", 1, 6, int),
            ("down_interval", 5, 600, float),
            ("down_backoff_max", 5, 1800, float),
            ("degrade_ratio", 1.2, 20.0, float),
            ("degrade_min_ms", 100, 60000, int),
        ):
            if key in src:
                try:
                    p[key] = max(lo, min(hi, cast(src[key])))
                except (TypeError, ValueError):
                    pass
        if "http_method" in src and str(src["http_method"]).lower() in ("head", "get"):
            p["http_method"] = str(src["http_method"]).lower()
        if p["down_backoff_max"] < p["down_interval"]:
            p["down_backoff_max"] = p["down_interval"]

    if isinstance(body.get("notify"), dict):
        try:
            proxy_raw = ((body["notify"].get("feishu") or {}).get("proxy") or "")
            if proxy_raw and "***" not in str(proxy_raw):
                parse_proxy(str(proxy_raw))          # 先校验，避免写坏配置
            _apply_notify(body["notify"])
        except NotifyError as e:
            return jsonify({"error": str(e)}), 400

    if isinstance(body.get("security"), dict):
        err = _apply_security(body["security"])
        if err:
            return jsonify({"error": err}), 400

    if isinstance(body.get("status_page"), dict):
        src = body["status_page"]
        sp = s.setdefault("status_page", copy.deepcopy(DEFAULT_SETTINGS["status_page"]))
        if "enabled" in src:
            sp["enabled"] = bool(src["enabled"])
        if "show_address" in src:
            sp["show_address"] = bool(src["show_address"])
        if "token" in src and src["token"] is not None:
            sp["token"] = str(src["token"]).strip()[:64]

    if isinstance(body.get("metrics"), dict):
        src = body["metrics"]
        mc = s.setdefault("metrics", {"token": ""})
        if "token" in src and src["token"] is not None:
            mc["token"] = str(src["token"]).strip()[:64]

    if isinstance(body.get("maintenance"), dict):
        src = body["maintenance"]
        mc = s.setdefault("maintenance", {"all_until": 0, "groups": {}, "note": ""})
        if "note" in src and src["note"] is not None:
            mc["note"] = str(src["note"]).strip()[:120]

    if isinstance(body.get("app"), dict):
        src = body["app"]
        appc = s.setdefault("app", copy.deepcopy(APP_DEFAULTS))
        for key, lo, hi in (("log_keep_days", 1, 90), ("log_max_kb", 64, 10240),
                            ("log_items", 100, 5000), ("history_days", 7, 365),
                            ("config_backup", 0, 20)):
            if key in src:
                try:
                    appc[key] = max(lo, min(hi, int(src[key])))
                except (TypeError, ValueError):
                    pass
        LOG.configure(keep_days=appc.get("log_keep_days"), max_kb=appc.get("log_max_kb"),
                      max_items=appc.get("log_items"))

    with CFG.lock:
        CFG.save()
    MON.reconfigure()                     # 并发/限速变了要重建闸门
    audit("修改设置", "", "、".join(sorted(k for k in body if isinstance(body.get(k), (dict, bool))))
          or "参数更新")
    return jsonify({"ok": True, "settings": public_settings()})


@app.post("/api/autostart")
def api_autostart():
    """开关开机自启。写入 HKCU\\...\\Run，命令固定用 pythonw，启动时无窗口。"""
    body = request.get_json(silent=True) or {}
    enabled = bool(body.get("enabled"))
    mod = TRAY
    if mod is None:
        return jsonify({"ok": False, "enabled": False,
                        "error": "开机自启仅支持 Windows 托盘模式运行"}), 400
    res = mod.set_autostart(enabled)
    if res.get("ok"):
        with CFG.lock:
            appc = CFG.settings.setdefault("app", copy.deepcopy(APP_DEFAULTS))
            appc["autostart"] = bool(res.get("enabled"))
            CFG.save()
        say("INFO", "开机自启已%s" % ("开启" if res.get("enabled") else "关闭"))
    else:
        say("WARN", "开机自启设置失败：%s" % res.get("error"))
    return jsonify(res), (200 if res.get("ok") else 400)


@app.get("/api/logs")
def api_logs():
    try:
        limit = int(request.args.get("limit") or 200)
    except (TypeError, ValueError):
        limit = 200
    level = (request.args.get("level") or "").upper()
    if level not in ("INFO", "WARN", "ERROR"):
        level = ""
    return jsonify({
        "items": LOG.tail(limit, level),
        "total": LOG.total,
        "size": LOG.file_size(),
        "file": os.path.basename(LOG.path),
        "keep_days": LOG.keep_days,
        "max_kb": LOG.max_bytes // 1024,
    })


@app.post("/api/logs/clear")
def api_logs_clear():
    LOG.clear()
    LOG.add("INFO", "日志已被手动清空")
    return jsonify({"ok": True})


def _apply_security(payload: dict) -> str | None:
    """更新安全配置，返回错误信息（None 表示成功）。"""
    sec = CFG.settings.setdefault("security", copy.deepcopy(SECURITY_DEFAULTS))
    auth = sec.setdefault("auth", copy.deepcopy(SECURITY_DEFAULTS["auth"]))
    rl = sec.setdefault("rate_limit", copy.deepcopy(SECURITY_DEFAULTS["rate_limit"]))

    if "block_metadata" in payload:
        sec["block_metadata"] = bool(payload["block_metadata"])

    if isinstance(payload.get("auth"), dict):
        src = payload["auth"]
        if "username" in src and src["username"] is not None:
            auth["username"] = str(src["username"]).strip()[:64]
        if "realm" in src and src["realm"] is not None:
            auth["realm"] = str(src["realm"]).strip().replace('"', "")[:64] or "NetSentinel"
        if "protect_healthz" in src:
            auth["protect_healthz"] = bool(src["protect_healthz"])
        pwd = src.get("password")
        if pwd:                                       # 只在填了新密码时更新
            if len(str(pwd)) < 8:
                return "访问密码至少 8 位"
            auth["password_hash"] = hash_password(str(pwd))
        if "enabled" in src:
            enabled = bool(src["enabled"])
            if enabled:
                if not auth.get("username"):
                    return "启用访问控制前请填写用户名"
                if not auth.get("password_hash") and not pwd:
                    return "启用访问控制前请设置访问密码（至少 8 位）"
            auth["enabled"] = enabled

    if isinstance(payload.get("rate_limit"), dict):
        src = payload["rate_limit"]
        if "enabled" in src:
            rl["enabled"] = bool(src["enabled"])
        for key, lo, hi in (("read_per_min", 10, 100000), ("write_per_min", 5, 10000),
                            ("notify_per_min", 1, 1000), ("ban_after", 1, 1000),
                            ("ban_minutes", 1, 1440)):
            if key in src:
                try:
                    rl[key] = max(lo, min(hi, int(src[key])))
                except (TypeError, ValueError):
                    pass
    return None


def _apply_notify(payload: dict) -> None:
    """更新告警配置。约定：密钥字段传空字符串表示「不改动」，传 null 表示「清空」。"""
    n = CFG.settings.setdefault("notify", copy.deepcopy(NOTIFY_DEFAULTS))
    for key in ("enabled", "notify_warn", "notify_recovery"):
        if key in payload:
            n[key] = bool(payload[key])
    for key in ("converge",):
        if key in payload:
            n[key] = bool(payload[key])
    for key, lo, hi in (("min_failures", 1, 10), ("cooldown_min", 0, 1440),
                        ("converge_window", 10, 600), ("converge_min", 2, 50)):
        if key in payload:
            try:
                n[key] = max(lo, min(hi, int(payload[key])))
            except (TypeError, ValueError):
                pass
    if isinstance(payload.get("channels"), list):
        chans = [c for c in payload["channels"] if c in ("feishu", "email")]
        n["channels"] = chans or ["feishu"]

    fs = n.setdefault("feishu", copy.deepcopy(NOTIFY_DEFAULTS["feishu"]))
    if isinstance(payload.get("feishu"), dict):
        src = payload["feishu"]
        for key in ("app_id", "receive_id_type", "receivers", "domain"):
            if key in src and src[key] is not None:
                fs[key] = str(src[key]).strip()[:500]
        if fs.get("receive_id_type") not in ("email", "open_id", "user_id", "union_id", "chat_id"):
            fs["receive_id_type"] = "email"
        if fs.get("domain") not in ("feishu.cn", "larksuite.com"):
            fs["domain"] = "feishu.cn"
        if "app_secret" in src:
            if src["app_secret"] is None:
                fs["app_secret"] = ""
            elif str(src["app_secret"]).strip():
                fs["app_secret"] = str(src["app_secret"]).strip()
        if "proxy" in src:
            val = "" if src["proxy"] is None else str(src["proxy"]).strip()
            cur = (fs.get("proxy") or "").strip()
            if val and "***" in val:
                # 前端回传的是脱敏值：沿用已保存的密码（用户只可能改了主机/端口/账号）
                new = parse_proxy(val)
                if new and new["password"] == "***":
                    old = parse_proxy(cur) if cur else None
                    new["password"] = (old or {}).get("password") or ""
                    val = proxy_to_url(new)
            else:
                parse_proxy(val)                    # 格式非法会抛 NotifyError，由上层返回 400
            fs["proxy"] = val

    em = n.setdefault("email", copy.deepcopy(NOTIFY_DEFAULTS["email"]))
    if isinstance(payload.get("email"), dict):
        src = payload["email"]
        for key in ("host", "username", "sender", "receivers"):
            if key in src and src[key] is not None:
                em[key] = str(src[key]).strip()[:500]
        for key in ("ssl", "starttls"):
            if key in src:
                em[key] = bool(src[key])
        if "port" in src:
            try:
                em["port"] = max(1, min(65535, int(src["port"])))
            except (TypeError, ValueError):
                pass
        if "password" in src:
            if src["password"] is None:
                em["password"] = ""
            elif str(src["password"]):
                em["password"] = str(src["password"])


@app.post("/api/notify/proxy-test")
def api_proxy_test():
    """只测试代理到飞书开放平台的连通性，不发消息、不需要 App 凭证。"""
    body = request.get_json(silent=True) or {}
    n = CFG.settings.get("notify") or {}
    fc = n.get("feishu") or {}
    domain = (fc.get("domain") or "feishu.cn").strip().strip(".") or "feishu.cn"
    raw = (body.get("proxy") if body.get("proxy") is not None else fc.get("proxy")) or ""
    if raw and "***" in str(raw):
        # 页面上的脱敏值（password 显示为 ***）→ 换回已保存的真实密码再测
        try:
            new = parse_proxy(str(raw))
            if new and new.get("password") == "***":
                old = parse_proxy(fc.get("proxy") or "")
                new["password"] = (old or {}).get("password") or ""
                raw = proxy_to_url(new)
        except NotifyError:
            pass
    try:
        info = parse_proxy(raw)
    except NotifyError as e:
        return jsonify({"ok": False, "detail": str(e)}), 400
    host = f"open.{domain}"
    t0 = time.time()
    try:
        if info:
            sock, how = _proxy_connect(host, 443, info, timeout=10)
        else:
            sock, how = socket.create_connection((host, 443), timeout=10), "直连"
        try:
            ctx = ssl.create_default_context()
            tls = ctx.wrap_socket(sock, server_hostname=host)
            tls.close()
        except ssl.SSLError as e:
            return jsonify({"ok": False, "detail": f"代理通了，但到 {host}:443 的 TLS 握手失败：{e}"}), 502
        except Exception:  # noqa: BLE001
            try:
                sock.close()
            except Exception:  # noqa: BLE001
                pass
            raise
    except NotifyError as e:
        return jsonify({"ok": False, "detail": str(e)}), 502
    except socket.timeout:
        return jsonify({"ok": False, "detail": f"连接超时：{'代理 ' + info['host'] + ':' + str(info['port']) if info else host + ':443'}"}), 502
    except OSError as e:
        where = f"代理 {info['host']}:{info['port']}" if info else f"{host}:443"
        return jsonify({"ok": False, "detail": f"无法连接{where}：{e}"}), 502
    ms = round((time.time() - t0) * 1000)
    via = f"经代理 {info['host']}:{info['port']}" if info else "直连"
    return jsonify({"ok": True, "detail": f"{via} 访问 {host}:443 正常（{how}，{ms} ms）", "latency_ms": ms})


@app.post("/api/notify/test")
def api_notify_test():
    body = request.get_json(silent=True) or {}
    channel = body.get("channel")
    if channel not in ("feishu", "email"):
        return jsonify({"error": "channel 需为 feishu 或 email"}), 400
    n = CFG.settings.get("notify") or {}
    name = "飞书" if channel == "feishu" else "邮件"
    text = "\n".join([
        f"🔔 这是一条来自 NetSentinel 的测试消息（{name}通道）",
        f"发送时间：{_fmt_dt(time.time())}",
        f"共监控 {len(CFG.targets)} 个目标，当前异常 {sum(1 for t in CFG.targets if (MON.runtimes.get(t['id']) and MON.runtimes[t['id']].status == 'down'))} 个",
        "收到说明配置成功，后续出现故障会按策略自动推送到这里。",
        "—— NetSentinel 内网连通性监测",
    ])
    # 逐个字段校验，给出可读的提示
    if channel == "feishu":
        f = n.get("feishu") or {}
        if not f.get("app_id") or not f.get("app_secret"):
            return jsonify({"error": "请先填写并保存 App ID 与 App Secret"}), 400
        if not split_list(f.get("receivers")):
            return jsonify({"error": "请先填写接收人"}), 400
    else:
        e = n.get("email") or {}
        if not e.get("host"):
            return jsonify({"error": "请先填写 SMTP 服务器"}), 400
        if not split_list(e.get("receivers")):
            return jsonify({"error": "请先填写收件人"}), 400

    results = MON.notifier.deliver(text, force=True, only=channel)
    ok = bool(results) and all(r["ok"] for r in results)
    detail = "；".join(f"{r['channel']}：{r['detail']}" for r in results)
    return jsonify({"ok": ok, "detail": detail}), (200 if ok else 502)


def _setup_logging() -> None:
    """把标准库日志（werkzeug 请求日志、未捕获异常）收进 LOG。

    pythonw 下没有 stderr，默认 handler 写 None 会抛异常；这里全部接管，
    同时屏蔽 werkzeug 的逐请求 access log，否则页面 5 秒轮询会把日志刷满。
    """
    import logging

    class _Handler(logging.Handler):
        def emit(self, record):
            try:
                LOG.add("ERROR" if record.levelno >= logging.ERROR else "WARN",
                        record.getMessage())
            except Exception:              # noqa: BLE001
                pass

    handler = _Handler()
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    root.addHandler(handler)
    root.setLevel(logging.WARNING)

    lg = logging.getLogger("werkzeug")
    lg.handlers = [handler]
    lg.propagate = False
    lg.setLevel(logging.WARNING)           # info 级 access log 直接丢弃

    def hook(exc_type, exc, tb):
        LOG.add("ERROR", "未捕获异常：%s: %s" % (exc_type.__name__, exc))

    sys.excepthook = hook


def _lan_ip() -> str:
    """取本机面向内网的 IPv4 地址，用于托盘悬停提示。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))      # UDP，不会真的发包
        return s.getsockname()[0]
    except Exception:                          # noqa: BLE001
        return "127.0.0.1"
    finally:
        s.close()


def _fmt_host(host: str) -> str:
    return "[%s]" % host if ":" in host else host


def _make_server(host: str, port: int, tries: int = 20):
    """创建 WSGI 服务器；端口被占用时顺延若干个，返回 (server, 实际端口)。"""
    from werkzeug.serving import make_server
    last = None
    for i in range(tries):
        try:
            return make_server(host, port + i, app, threaded=True), port + i
        except (OSError, SystemExit) as e:     # werkzeug 端口占用时直接 sys.exit
            last = e
    raise RuntimeError("从 %d 起连续 %d 个端口都被占用：%s" % (port, tries, last))


def _runtime_path() -> str:
    return os.path.join(DATA_DIR, "runtime.json")


def _write_runtime(url: str, port: int) -> None:
    """记录实际监听地址：端口被占用顺延后，启动脚本和排障都能找到真正的页面。"""
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = _runtime_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"url": url, "port": port, "pid": os.getpid(),
                       "started": datetime.now().isoformat(timespec="seconds")},
                      f, ensure_ascii=False)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        atomic_replace(tmp, _runtime_path())
    except Exception:                          # noqa: BLE001
        log_exc("写入 runtime.json")


def _clear_runtime() -> None:
    try:
        os.remove(_runtime_path())
    except OSError:
        pass


def _load_tray():
    if os.name != "nt":
        return None
    try:
        import tray_win
        return tray_win if tray_win.AVAILABLE else None
    except Exception:                          # noqa: BLE001
        log_exc("加载托盘模块")
        return None


def main() -> None:
    global CONSOLE, TRAY
    # pythonw 下没有控制台，sys.stdout / sys.stderr 都是 None；
    # 任何 print（包括 werkzeug 内部）都会抛 AttributeError，先换成哑流。
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    if sys.version_info < (3, 7):
        try:
            sys.stderr.write("需要 Python 3.7 及以上版本（Windows 7 最高可用 3.8.10）\n")
        except Exception:                      # noqa: BLE001
            pass
        raise SystemExit(1)

    ap = argparse.ArgumentParser(description="NetSentinel 内网连通性监测（后台运行）")
    ap.add_argument("--host", default="0.0.0.0", help="监听地址，默认 0.0.0.0；只给本机用可填 127.0.0.1")
    ap.add_argument("--port", type=int, default=8000, help="监听端口，默认 8000；被占用时自动顺延")
    ap.add_argument("--interval", type=int, help="每个目标的期望刷新周期（秒），建议 60-300")
    ap.add_argument("--concurrency", type=int, help="同时探测数上限，默认 2（内网慢建议 1-2）")
    ap.add_argument("--qps", type=float, help="全局探测速率上限（次/秒），默认 2.0")
    ap.add_argument("--auth", metavar="用户:密码",
                    help="启用访问控制并设置密码（至少 8 位），写入配置后长期生效")
    ap.add_argument("--tray", action="store_true",
                    help="以托盘方式运行（Windows 默认，供开机自启使用，无控制台）")
    ap.add_argument("--console", action="store_true",
                    help="前台调试模式：显示控制台输出，不使用托盘")
    args = ap.parse_args()

    CONSOLE = bool(args.console) or os.name != "nt"

    if args.interval:
        CFG.settings.setdefault("probe", copy.deepcopy(DEFAULT_SETTINGS["probe"]))["target_refresh"] = \
            max(15, min(1800, args.interval))
        CFG.settings["interval"] = max(30, min(3600, args.interval))
    if args.concurrency:
        CFG.settings.setdefault("probe", copy.deepcopy(DEFAULT_SETTINGS["probe"]))["max_concurrency"] = \
            max(1, min(8, args.concurrency))
    if args.qps:
        CFG.settings.setdefault("probe", copy.deepcopy(DEFAULT_SETTINGS["probe"]))["max_qps"] = \
            max(0.2, min(20.0, args.qps))

    if args.auth:
        user, _, pwd = args.auth.partition(":")
        if not user or len(pwd) < 8:
            ap.error("--auth 格式为 用户名:密码，密码至少 8 位")
        with CFG.lock:
            sec = CFG.settings.setdefault("security", copy.deepcopy(SECURITY_DEFAULTS))
            auth = sec.setdefault("auth", copy.deepcopy(SECURITY_DEFAULTS["auth"]))
            auth.update({"enabled": True, "username": user, "password_hash": hash_password(pwd)})
            CFG.save()
        say("INFO", "已启用访问控制，用户 %s" % user)

    if CFG.need_save:
        with CFG.lock:
            CFG.save()

    # 日志参数按配置生效，并启动每日清理线程
    a = CFG.settings.get("app") or {}
    LOG.configure(keep_days=a.get("log_keep_days"), max_kb=a.get("log_max_kb"),
                  max_items=a.get("log_items"))
    LOG.start_maintenance()
    _setup_logging()

    p = CFG.settings.get("probe") or {}
    n = len([t for t in CFG.targets if t.get("enabled", True)])
    want = max(10.0, float(p.get("target_refresh") or 120))
    qps = max(0.2, float(p.get("max_qps") or 2.0))
    conc = max(1, int(p.get("max_concurrency") or 2))
    MON.reconfigure()
    eff = max(want, n / qps if qps else 0)

    tray_mod = None if args.console else _load_tray()
    TRAY = tray_mod                        # 供设置接口读取托盘/自启状态
    if os.name == "nt" and tray_mod is None and not args.console:
        say("WARN", "未加载到托盘组件（多半是没装 pywin32），程序将无界面运行；"
                     "执行 python -m pip install pywin32 后重启即可")
    holder = None
    if tray_mod is not None:
        holder = tray_mod.single_instance()
        if holder is None:                     # 已有实例在跑：静默退出，不打扰用户
            return

    try:
        srv, actual_port = _make_server(args.host, args.port)
    except Exception:                          # noqa: BLE001
        log_exc("启动 HTTP 服务")
        say("ERROR", "HTTP 服务启动失败，端口 %d 起均不可用" % args.port)
        return

    shown = args.host
    if shown in ("0.0.0.0", "", "::"):
        shown = _lan_ip()
    url = "http://%s:%d/" % (_fmt_host(shown), actual_port)
    global PUBLIC_BASE
    PUBLIC_BASE = url.rstrip("/")
    tip = ("网络监测工具 - " + url)[:120]
    _write_runtime(url, actual_port)           # 供启动脚本打开正确端口

    srv_ref = {"srv": srv}

    def restart_server() -> None:
        """自监控发现接口无响应时调用：关掉旧服务、重新绑定同一个端口。"""
        old_srv = srv_ref.get("srv")
        try:
            if old_srv is not None:
                old_srv.shutdown()
        except Exception:                     # noqa: BLE001
            pass
        new_srv, _port = _make_server(args.host, actual_port, tries=1)
        srv_ref["srv"] = new_srv
        threading.Thread(target=new_srv.serve_forever, daemon=True, name="http").start()

    global WATCHDOG
    WATCHDOG = Watchdog(args.host, actual_port, restart_server)
    WATCHDOG.start()

    MON.start()
    atexit.register(lambda: MON._flush_stats(force=True))
    atexit.register(lambda: MON._flush_history(force=True))

    pyver = sys.version.split()[0]
    osname = ("Windows %s" % sys.getwindowsversion().major) if os.name == "nt" else sys.platform
    say("INFO", "服务启动：Python %s · %s · %s · %d 个目标" % (pyver, osname, url, n))
    if eff > want * 1.2:
        say("WARN", "目标较多，实际刷新周期约 %.0fs（期望 %.0fs），已自动降频" % (eff, want))
    auth_enabled = bool((CFG.settings.get("security") or {}).get("auth", {}).get("enabled"))
    if args.host not in ("127.0.0.1", "localhost", "::1") and not auth_enabled:
        say("WARN", "监听所有网卡但未启用访问控制，局域网内任何人都能改配置、查看内网地址")

    def stop_all() -> None:
        _clear_runtime()
        try:
            MON.stop.set()
        except Exception:                      # noqa: BLE001
            pass
        for fn in (MON._flush_stats, MON._flush_history):
            try:
                fn(force=True)
            except Exception:                  # noqa: BLE001
                pass
        try:
            srv_ref["srv"].shutdown()
        except Exception:                      # noqa: BLE001
            pass

    if tray_mod is not None:
        def on_exit() -> None:
            stop_all()
            say("INFO", "服务已退出")
            os._exit(0)                        # 托盘模式下确保进程干净结束

        try:
            t = tray_mod.Tray(tip, url, on_exit=on_exit)
        except Exception:                      # noqa: BLE001
            log_exc("创建托盘")
            tray_mod = None
            TRAY = None
        else:
            threading.Thread(target=srv_ref["srv"].serve_forever, daemon=True,
                             name="http").start()
            try:
                t.run()                        # 阻塞在消息循环，直到用户点「退出」
            except Exception:                  # noqa: BLE001
                log_exc("托盘消息循环")
                say("ERROR", "托盘启动失败，服务仍在后台运行但没有退出入口；"
                             "请结束 pythonw.exe 后查看本日志")
                while True:                    # 保住 HTTP 服务，便于从页面排查
                    time.sleep(3600)
            return

    # 前台模式（Linux / --console / 托盘不可用）
    threading.Thread(target=srv_ref["srv"].serve_forever, daemon=True, name="http").start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        say("INFO", "收到中断，正在退出")
    finally:
        stop_all()


if __name__ == "__main__":
    main()
