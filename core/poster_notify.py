# -*- coding: utf-8 -*-
"""PortGuard -> Poster 推送桥接层。

设计目标：
1. 只依赖标准库 + core/poster_client.py，符合 PortGuard 零重型依赖的定位；
2. 所有推送都在后台线程里做，失败静默，绝不影响内核封禁主链路；
3. Push Key 只从 config.json 读取，不写日志、不随响应返回；
4. Base URL 做 SSRF 校验，默认拒绝私网/环回地址（可显式开启）。
"""
import ipaddress
import re
import socket
import threading
import time
import urllib.parse
from collections import deque

from core.db import get_db, load_config
from core.poster_client import PosterClient

OVERVIEW_CARD_KEY = "portguard-security-overview"

def _safe_slug(value, limit=48, allow_slash=False):
    """把用户输入规整为 Poster 频道/子频道 slug，避免注入换行或路径片段。"""
    text = re.sub(r"[\r\n\t]+", " ", str(value or ""))
    pattern = r"[^A-Za-z0-9_./-]+" if allow_slash else r"[^A-Za-z0-9_.-]+"
    text = re.sub(pattern, "-", text).strip("-").lower()
    return text[:limit].strip("-")


# 后台并发上限，防止推送风暴拖垮防御进程
_MAX_CONCURRENT = 8
_SEMA = threading.BoundedSemaphore(_MAX_CONCURRENT)

_WORKERS_STARTED = False
_WORKERS_LOCK = threading.Lock()
_LAST_REPORT_DATE = ""

_RECENT_BANS = deque(maxlen=512)
_RECENT_BANS_LOCK = threading.Lock()
_LAST_WAVE_TS = 0.0
_LAST_WAVE_TS_BY_TASK = {}

_LIVE_CARD_LAST_RUN = {}

_C2_COOLDOWN_SECONDS = 300.0
_C2_LAST_LOCK = threading.Lock()
_C2_LAST_FP = ""
_C2_LAST_TS = 0.0

# 事件名 -> 配置开关
_EVENT_SWITCH = {
    "ban": "notify_ban",
    "unban": "notify_unban",
    "new_port": "notify_new_port",
    "c2": "notify_c2",
    "ops": "notify_ops",
    "cluster": "notify_cluster",
    "report": "notify_report",
    "wave": "notify_wave",
}

# 推送任务：类型 -> 可选策略
TASK_TYPES = ("realtime", "scheduled")
TASK_STRATEGIES = (
    "ban", "wave", "unban", "new_port", "c2", "ops", "cluster",
    "report", "live_card",
)
_REALTIME_STRATEGIES = ("ban", "wave", "unban", "new_port", "c2", "ops", "cluster")
_SCHEDULED_STRATEGIES = ("report", "live_card")
_STRATEGY_LABELS = {
    "ban": "封禁告警", "wave": "攻击潮聚合", "unban": "人工解封",
    "new_port": "新增监听端口", "c2": "C2 失陷告警", "ops": "运维事件",
    "cluster": "集群与策略变更", "report": "每日安全日报",
    "live_card": "安全概览实时卡",
}


def _clamp_int(value, default, lo, hi):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def normalize_tasks(raw, legacy=None):
    """规范化推送任务列表。

    - raw 为 list：按任务定义返回（允许空列表，表示不使用任务）；
    - raw 缺失：按旧版事件开关生成等价任务，保证升级后行为不丢失。
    """
    if isinstance(raw, list):
        tasks = []
        for i, item in enumerate(raw):
            if not isinstance(item, dict):
                continue
            ttype = str(item.get("type") or "realtime")
            if ttype not in TASK_TYPES:
                ttype = "realtime"
            events = item.get("events")
            if not isinstance(events, list):
                events = [str(item.get("strategy") or "")]
            events = [str(e) for e in events if str(e) in TASK_STRATEGIES]
            if not events:
                continue
            # 任务类型与策略保持一致，避免定时策略落到实时分发里
            allowed = _SCHEDULED_STRATEGIES if ttype == "scheduled" else _REALTIME_STRATEGIES
            events = [e for e in events if e in allowed]
            if not events:
                continue
            raw_id = str(item.get("id") or "")
            safe_id = re.sub(r"[^A-Za-z0-9_-]", "", raw_id)[:64]
            if not safe_id:
                safe_id = "task_%d_%d" % (int(time.time()), i)
            tasks.append({
                "id": safe_id,
                "name": str(item.get("name") or _STRATEGY_LABELS.get(events[0], "推送任务"))[:80],
                "type": ttype,
                "events": events,
                "enabled": bool(item.get("enabled", True)),
                "channel": _safe_slug(item.get("channel"), 48, allow_slash=True),
                "subchannel": _safe_slug(item.get("subchannel") or item.get("sub_channel"), 32),
                "hour": _clamp_int(item.get("hour", 9), 9, 0, 23),
                "interval": _clamp_int(item.get("interval", 60), 60, 30, 86400),
                "threshold": _clamp_int(item.get("threshold", 8), 8, 2, 1000),
                "window": _clamp_int(item.get("window", 60), 60, 5, 86400),
            })
        return tasks

    legacy = legacy if isinstance(legacy, dict) else {}
    realtime = [e for e in _REALTIME_STRATEGIES if legacy.get(_EVENT_SWITCH[e])]
    scheduled = []
    if legacy.get("notify_report"):
        scheduled.append("report")
    if legacy.get("live_card_enabled"):
        scheduled.append("live_card")
    tasks = []
    if realtime:
        tasks.append({
            "id": "legacy_realtime", "name": "实时安全事件（兼容旧配置）",
            "type": "realtime", "events": realtime, "enabled": True, "channel": "", "subchannel": "",
            "hour": 9, "interval": 60,
            "threshold": _clamp_int(legacy.get("wave_threshold"), 8, 2, 1000),
            "window": _clamp_int(legacy.get("wave_window_seconds"), 60, 5, 86400),
        })
    if scheduled:
        tasks.append({
            "id": "legacy_scheduled", "name": "周期汇总（兼容旧配置）",
            "type": "scheduled", "events": scheduled, "enabled": True, "channel": "", "subchannel": "",
            "hour": _clamp_int(legacy.get("report_hour"), 9, 0, 23),
            "interval": _clamp_int(legacy.get("live_card_interval_seconds"), 60, 30, 86400),
            "threshold": 8, "window": 60,
        })
    return tasks


def _task_pc(pc, task):
    """任务可覆盖默认频道/子频道，其余服务器配置共用全局设置。"""
    merged = dict(pc)
    channel = _safe_slug((task or {}).get("channel"), 48, allow_slash=True)
    if channel:
        merged["channel"] = channel
    subchannel = _safe_slug((task or {}).get("subchannel") or (task or {}).get("sub_channel"), 32)
    if subchannel:
        merged["subchannel"] = subchannel
    return merged


def _target_channel(pc):
    channel = _safe_slug(pc.get("channel"), 48, allow_slash=True) or "portguard"
    subchannel = _safe_slug(pc.get("subchannel"), 32)
    return channel + ("." + subchannel if subchannel else "")


def _task_card_key(task):
    return OVERVIEW_CARD_KEY + ":" + str((task or {}).get("id") or "default")


# ---------------------------------------------------------------------------
# 配置与 URL 校验
# ---------------------------------------------------------------------------

def get_poster_config(cfg=None):
    """读取 poster_push 配置，返回合并了默认值的字典。"""
    if cfg is None:
        from core.db import load_config
        cfg = load_config()
    defaults = {
        "enabled": False,
        "base_url": "",
        "push_key": "",
        "channel": "portguard",
        "subchannel": "",
        "source": "portguard",
        "allow_private_endpoint": False,
        "notify_ban": True,
        "notify_unban": False,
        "notify_new_port": True,
        "notify_c2": True,
        "notify_ops": True,
        "notify_cluster": True,
        "notify_report": True,
        "notify_wave": True,
        "live_card_enabled": False,
        "live_card_interval_seconds": 60,
        "report_hour": 9,
        "wave_threshold": 8,
        "wave_window_seconds": 60,
        "tasks": [],
    }
    raw = cfg.get("poster_push") if isinstance(cfg, dict) else None
    if not isinstance(raw, dict) and isinstance(cfg, dict):
        # 兼容直接传入内层 poster_push 字典的调用方（空字典 {} 仍走默认禁用）
        if any(k in cfg for k in ("enabled", "base_url", "push_key", "tasks", "channel", "notify_report", "live_card_enabled")):
            raw = cfg
    if not isinstance(raw, dict):
        defaults["tasks"] = normalize_tasks(None, defaults)
        return defaults
    result = dict(defaults)
    for key in defaults:
        if key in raw:
            result[key] = raw[key]
    result["tasks"] = normalize_tasks(raw.get("tasks"), raw)
    return result


def _check_ip_obj(ip_obj, allow_private):
    """拒绝任何链路本地/元数据/保留地址；私网与环回需显式开启。"""
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return False, "拒绝访问链路本地、组播或保留地址（含云元数据 169.254.169.254）"
    if ip_obj.is_loopback or ip_obj.is_private:
        if not allow_private:
            return False, "目标为私网/环回地址，请先在配置中开启「允许私网 Poster 地址」"
    return True, ""


def validate_endpoint(base_url, allow_private=False):
    """校验 Poster 服务地址，防止把推送功能变成 SSRF 跳板。"""
    url = str(base_url or "").strip()
    if not url:
        return False, "请先填写 Poster 服务地址"
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return False, "服务地址格式不正确"
    if parsed.scheme not in ("http", "https"):
        return False, "仅支持 http:// 或 https:// 地址"
    if parsed.username or parsed.password:
        return False, "服务地址中不允许包含用户名或密码"
    if not parsed.hostname or parsed.fragment:
        return False, "服务地址缺少主机名或包含非法的 # 片段"
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False, "服务地址端口不合法"
    if not (1 <= port <= 65535):
        return False, "服务地址端口不合法"

    host = parsed.hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(host)
        return _check_ip_obj(ip_obj, bool(allow_private))
    except ValueError:
        pass

    # 域名：解析出的所有地址都必须安全，避免 DNS 指向私网
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except Exception:
        return False, "无法解析 Poster 服务域名"
    if not infos:
        return False, "无法解析 Poster 服务域名"
    for info in infos:
        try:
            ip_obj = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            return False, "域名解析结果不合法"
        ok, err = _check_ip_obj(ip_obj, bool(allow_private))
        if not ok:
            return False, err
    return True, ""


def _build_client(pc):
    return PosterClient(
        str(pc.get("base_url") or "").strip(),
        str(pc.get("push_key") or "").strip(),
        source=str(pc.get("source") or "portguard"),
        timeout=6.0,
        max_retries=1,
    )


# ---------------------------------------------------------------------------
# 消息构造
# ---------------------------------------------------------------------------

def _level_of(text):
    text = str(text or "")
    if any(k in text for k in ("极高危", "critical", "失陷", "攻击潮")):
        return "critical"
    if any(k in text for k in ("高危", "high")):
        return "timeSensitive"
    if any(k in text for k in ("中危", "warning")):
        return "active"
    return "active"


_LEVEL_ALIASES = {
    "high": "timeSensitive",
    "urgent": "timeSensitive",
    "warning": "active",
    "emergency": "critical",
    "fatal": "critical",
    "low": "passive",
    "silent": "passive",
    "info": "active",
    "normal": "active",
}


def _canonical_level(level):
    text = str(level or "active").strip()
    return _LEVEL_ALIASES.get(text, text)


def _tone_of(level):
    return {
        "critical": "danger",
        "timeSensitive": "warning",
        "active": "accent",
        "passive": "neutral",
    }.get(_canonical_level(level), "accent")


def _event_thread(event):
    return {
        "ban": "内核封禁",
        "unban": "人工解封",
        "new_port": "新增监听端口",
        "c2": "C2 失陷告警",
        "ops": "运维事件",
        "cluster": "集群与策略",
        "report": "安全报表",
        "wave": "攻击潮聚合",
    }.get(event, "安全事件")


def build_payload(event, title, body="", *, level=None, tone=None, metrics=None,
                  timeline=None, markdown=None, tags=None, actions=None,
                  card_key=None, summary=None, subtitle=None, footer=None,
                  progress=None, pc=None):
    """构造符合 poster.push.v1 规范的消息体。"""
    pc = pc or get_poster_config()
    level = _canonical_level(level or _level_of(event if event == "c2" else title))
    payload = {
        "channel": _safe_slug(pc.get("channel"), 48, allow_slash=True) or "portguard",
        "thread": _event_thread(event),
        "title": str(title)[:300],
        "subtitle": str(subtitle or "")[:300],
        "footer": str(footer or "")[:240],
        "level": level,
        "tone": tone or _tone_of(level),
        "source": str(pc.get("source") or "portguard"),
        "tags": ["PortGuard", _event_thread(event)] + [str(t)[:32] for t in (tags or [])[:8]],
        "body": str(body or "")[:200000],
        "meta": {"schema_version": 1, "source": "portguard", "event": event},
    }
    subchannel = _safe_slug(pc.get("subchannel"), 32)
    if subchannel:
        payload["subchannel"] = subchannel
    if summary:
        payload["summary"] = str(summary)[:280]
    if card_key:
        payload["card_key"] = str(card_key)[:80]
    blocks = []
    if metrics:
        items = []
        if isinstance(metrics, dict):
            items = [{"key": str(k)[:48], "label": str(v.get("label") or k)[:64],
                      "value": str(v.get("value", ""))[:120],
                      "unit": str(v.get("unit") or "")[:24],
                      "delta": str(v.get("delta") or "")[:32],
                      "tone": v.get("tone") or "accent"}
                     for k, v in metrics.items() if isinstance(v, dict)]
        else:
            for item in metrics:
                if not isinstance(item, dict):
                    continue
                items.append({
                    "key": str(item.get("key") or item.get("label") or "metric")[:48],
                    "label": str(item.get("label") or item.get("key") or "指标")[:64],
                    "value": str(item.get("value", ""))[:120],
                    "unit": str(item.get("unit") or "")[:24],
                    "delta": str(item.get("delta") or "")[:32],
                    "tone": item.get("tone") or "accent",
                })
        if items:
            blocks.append({"type": "metrics", "items": items[:24]})
    if isinstance(progress, dict) and progress.get("percent") is not None:
        try:
            percent = max(0, min(100, int(progress.get("percent") or 0)))
        except (TypeError, ValueError):
            percent = 0
        blocks.append({
            "type": "progress",
            "label": str(progress.get("label") or "进度")[:80],
            "status": str(progress.get("status") or "")[:48],
            "percent": percent,
            "tone": progress.get("tone") or tone or _tone_of(level),
        })
    if timeline:
        blocks.append({"type": "timeline", "items": list(timeline)[:30]})
    if markdown:
        blocks.append({"type": "markdown", "text": str(markdown)[:200000]})
    if blocks:
        payload["blocks"] = blocks
    if actions:
        payload["actions"] = [a for a in actions if isinstance(a, dict)][:8]
    return payload


def _md_escape(value):
    """转义 Markdown 表格单元格，避免管道符或换行破坏排版。"""
    return str(value or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")[:500]


def _md_table(headers, rows):
    """生成 GFM 表格，Poster Web/iOS 均原生渲染。"""
    lines = ["| " + " | ".join(_md_escape(h) for h in headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_md_escape(c) for c in row) + " |")
    return "\n".join(lines)


def _copy_action(label, value):
    """构造 Poster copy 动作，便于一键复制 IP / 报表内容。"""
    text = str(value or "").strip()
    if not text:
        return None
    return {"type": "copy", "label": str(label)[:48], "value": text[:4000]}


def _actions(*candidates):
    return [a for a in candidates if isinstance(a, dict)]


def _send_sync(payload, pc=None):
    pc = pc or get_poster_config()
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return False, err
    if not str(pc.get("push_key") or "").strip():
        return False, "未配置 Poster Push Key"
    try:
        result = _build_client(pc).push(payload)
        return True, str(result.get("msg") or result.get("message") or "已推送到 Poster")
    except Exception as exc:
        # 绝不把 push_key 或完整 URL 带进错误文本
        return False, "Poster 推送失败: %s" % str(exc)[:200]


def _dispatch_async(payload, pc):
    if not _SEMA.acquire(blocking=False):
        return False
    def _runner():
        try:
            _send_sync(payload, pc)
        except Exception:
            pass
        finally:
            _SEMA.release()
    try:
        threading.Thread(target=_runner, daemon=True, name="PosterPush").start()
    except Exception:
        _SEMA.release()
        return False
    return True


def _send_event(event, title, body="", pc=None, **kwargs):
    """按给定配置直接异步推送，不再做任务匹配（供定时任务与测试复用）。"""
    pc = pc or get_poster_config()
    payload = build_payload(event, title, body, pc=pc, **kwargs)
    return _dispatch_async(payload, pc)


def notify(event, title, body="", **kwargs):
    """异步推送一个事件。

    - 若配置采用任务模式（pc["tasks"] 为 list，含空列表或已停用任务），
      则严格只分发给匹配该事件的启用中实时任务，绝不回退到旧版默认开关；
    - 仅当旧版/极简配置不含 tasks 列表时，才回退到旧版事件开关。
    """
    pc = get_poster_config(kwargs.pop("cfg", None))
    if not pc.get("enabled"):
        return False
    raw_tasks = pc.get("tasks")
    if isinstance(raw_tasks, list):
        tasks = [t for t in raw_tasks
                 if isinstance(t, dict) and t.get("enabled")
                 and t.get("type") == "realtime" and event in (t.get("events") or [])]
        if not tasks:
            return False
        dispatched = False
        for task in tasks:
            try:
                if _send_event(event, title, body, pc=_task_pc(pc, task), **kwargs):
                    dispatched = True
            except Exception:
                pass
        return dispatched
    switch = _EVENT_SWITCH.get(event)
    if switch and not pc.get(switch):
        return False
    return _send_event(event, title, body, pc=pc, **kwargs)


def test_connection(cfg=None):
    """供控制台「测试发送」调用，同步返回结果。"""
    pc = get_poster_config(cfg)
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return {"success": False, "msg": err}
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    md = "### 推送配置校验\n\n" + _md_table(
        ["项目", "状态"], [("推送通道", "Poster · poster.push.v1"),
                       ("认证", "Push Key 已配置"), ("测试时间", now)]) \
        + "\n\n---\n\n- [x] 消息已送达 Poster\n- [ ] 请确认目标频道显示正常"
    payload = build_payload(
        "ops", "PortGuard 推送连通性测试",
        "如果你在 Poster 里看到这条消息，说明推送通道已配置成功。",
        subtitle="通道校验 · Poster v1",
        summary="Poster 推送通道已连通",
        pc=pc, level="active", tone="success",
        metrics={"node": {"label": "节点", "value": "PortGuard"},
                 "status": {"label": "状态", "value": "OK", "tone": "success"}},
        timeline=[{"time": now, "title": "测试时间", "text": "连通性校验通过", "tone": "success"}],
        markdown=md, footer="PortGuard · 配置校验",
        actions=_actions(_copy_action("复制校验详情", md)),
    )
    ok, msg = _send_sync(payload, pc)
    return {"success": ok, "msg": msg if ok else "测试失败: " + msg}


def _query_one(sql, params=()):
    """只读查询单行，异常时返回 None，不影响推送主流程。"""
    rows = _query_all(sql, params, limit=1)
    return rows[0] if rows else None


def _query_all(sql, params=(), limit=50):
    """只读查询多行，异常时返回空列表。"""
    conn = None
    try:
        conn = get_db()
        rows = conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows][:limit]
    except Exception:
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _build_task_payload(event, pc, task):
    """按策略从当前系统真实数据生成消息；无数据时返回 (None, 原因)。"""
    now_text = time.strftime("%Y-%m-%d %H:%M:%S")

    if event == "ban":
        row = _query_one(
            "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.country, "
            "e.attack_time, COALESCE(b.reason, '') AS reason "
            "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
            "WHERE e.status = 'BANNED' ORDER BY e.timestamp DESC LIMIT 1")
        if not row:
            row = _query_one(
                "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.country, "
                "e.attack_time, COALESCE(b.reason, '') AS reason "
                "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
                "ORDER BY e.timestamp DESC LIMIT 1")
        if not row:
            return None, "当前暂无封禁事件"
        ip = str(row.get("ip") or "-")
        port = str(row.get("port") or "-")
        level = str(row.get("level") or "高危")
        reason = str(row.get("reason") or row.get("category") or "端口探测")
        country = str(row.get("country") or "分析中")
        category = str(row.get("category") or "端口探测")
        md = "### 拦截详情\n\n" + _md_table(
            ["项目", "内容"],
            [("攻击 IP", "`%s`" % ip), ("目标端口", "%s (%s)" % (port, row.get("port_name") or "-")),
             ("威胁等级", level), ("命中原因", reason), ("来源地域", country),
             ("攻击类型", category), ("拦截时间", row.get("attack_time") or now_text)]) \
            + "\n\n---\n\n- [x] 内核封禁已下发\n- [ ] 建议复核来源 IP 与业务影响"
        payload = build_payload(
            "ban", "🛡️ 已阻断恶意地址 %s" % ip,
            "触发原因：%s\n目标端口：%s\n威胁等级：%s\n来源地域：%s\n时间：%s" % (
                reason, port, level, country, row.get("attack_time") or now_text),
            subtitle="%s · %s · %s" % (level, port, reason),
            summary="%s 命中 %s，已由内核封禁" % (ip, port),
            level=_level_of(level), tone=_level_tone(level), pc=pc,
            metrics={
                "ip": {"label": "攻击 IP", "value": ip[:120], "tone": "danger"},
                "port": {"label": "目标端口", "value": port[:120]},
                "level": {"label": "威胁等级", "value": level[:60], "tone": _level_tone(level)},
                "country": {"label": "来源地域", "value": country[:120]},
            },
            timeline=[{"time": row.get("attack_time") or now_text, "title": "触发封禁",
                       "text": reason, "tone": "danger"}],
            markdown=md, footer="PortGuard · 内核主动诱捕防御",
            tags=[category, country],
            actions=_actions(_copy_action("复制攻击 IP", ip), _copy_action("复制拦截详情", md)))
        return payload, ""

    if event == "wave":
        window = _clamp_int(task.get("window"), 60, 5, 86400)
        threshold = _clamp_int(task.get("threshold"), 8, 2, 1000)
        row = _query_one(
            "SELECT COUNT(*) AS c, COUNT(DISTINCT ip) AS ips FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ?",
            (int(time.time()) - window,))
        total = int((row or {}).get("c") or 0)
        ip_count = int((row or {}).get("ips") or 0)
        if not total:
            return None, "当前 %d 秒窗口内暂无封禁事件" % window
        recent = _query_all(
            "SELECT ip, port, level, attack_time, timestamp FROM events "
            "WHERE status = 'BANNED' AND timestamp >= ? ORDER BY timestamp DESC LIMIT 6",
            (int(time.time()) - window,))
        ips = [str(r.get("ip") or "-") for r in recent]
        md = "### 攻击潮概览\n\n" + _md_table(
            ["指标", "数值"],
            [("窗口封禁事件", str(total)), ("攻击 IP", str(ip_count)),
             ("统计窗口", "%d 秒" % window), ("任务阈值", "%d 个 IP" % threshold),
             ("汇总时间", now_text)]) + "\n\n"
        if recent:
            md += "**窗口内最新封禁**\n\n" + _md_table(
                ["时间", "IP", "端口", "等级"],
                [(r.get("attack_time") or "-", r.get("ip") or "-",
                  r.get("port") or "-", r.get("level") or "-") for r in recent]) + "\n\n"
        md += "---\n\n处置建议：\n\n- [ ] 检查云安全组与业务暴露面\n- [ ] 确认是否为正常业务探测"
        percent = min(100, int(ip_count * 100 / threshold))
        payload = build_payload(
            "wave", "🚨 攻击潮聚合告警：%d 个地址在 %d 秒内被阻断" % (ip_count, window),
            "按当前任务窗口实时汇总。\n封禁事件：%d 条\n攻击 IP：%d 个\n时间：%s" % (
                total, ip_count, now_text),
            subtitle="%d 秒窗口 · 阈值 %d" % (window, threshold),
            summary="%d 个 IP 在 %d 秒内被阻断" % (ip_count, window),
            level="critical", tone="danger", pc=pc,
            metrics={
                "events": {"label": "窗口封禁数", "value": str(total), "tone": "danger"},
                "ips": {"label": "攻击 IP", "value": str(ip_count)},
                "window": {"label": "统计窗口", "value": str(window), "unit": "秒"},
            },
            progress={"label": "攻击潮阈值进度", "status": "%d / %d IP" % (ip_count, threshold),
                      "percent": percent, "tone": "danger"},
            timeline=[{
                "time": r.get("attack_time") or now_text,
                "title": str(r.get("ip") or "未知 IP"),
                "text": "端口 %s · %s" % (r.get("port") or "-", r.get("level") or "-"),
                "tone": "danger",
            } for r in recent],
            markdown=md, footer="PortGuard · 攻击潮聚合",
            actions=_actions(_copy_action("复制攻击 IP", "\n".join(ips)), _copy_action("复制告警详情", md)))
        return payload, ""

    if event == "unban":
        row = _query_one(
            "SELECT ip, unban_time, source_node FROM unbanned_ips "
            "ORDER BY timestamp DESC LIMIT 1")
        if not row:
            return None, "当前暂无解封记录"
        ip = str(row.get("ip") or "-")
        operator = str(row.get("source_node") or "控制台")
        unban_time = str(row.get("unban_time") or now_text)
        md = "### 解封记录\n\n" + _md_table(
            ["项目", "内容"],
            [("已解封 IP", "`%s`" % ip), ("操作人", operator), ("解封时间", unban_time),
             ("汇总时间", now_text)]) + "\n\n---\n\n- [x] 已从封禁列表移除\n- [ ] 建议确认后续访问行为"
        payload = build_payload(
            "unban", "🔓 已解封 %s" % ip,
            "操作人：%s\n解封时间：%s\n汇总时间：%s" % (operator, unban_time, now_text),
            subtitle="操作人：%s" % operator,
            summary="%s 已由 %s 解封" % (ip, operator),
            level="passive", tone="success", pc=pc,
            metrics={"ip": {"label": "已解封 IP", "value": ip[:120], "tone": "success"},
                     "operator": {"label": "操作人", "value": operator[:120]}},
            timeline=[{"time": unban_time, "title": "人工解封",
                       "text": "操作人：%s" % operator, "tone": "success"}],
            markdown=md, footer="PortGuard · 封禁管理",
            actions=_actions(_copy_action("复制 IP", ip)))
        return payload, ""

    if event == "new_port":
        try:
            from sentry_daemon import get_raw_kernel_listen_ports_with_details
            details = get_raw_kernel_listen_ports_with_details() or {}
        except Exception:
            details = {}
        if not details:
            return None, "当前未获取到监听端口（仅支持 Linux /proc）"
        items = sorted(details.values(), key=lambda x: x.get("port", 0))[:20]
        rows = [(str(i.get("port") or "-"), str(i.get("process") or "未知进程"), str(i.get("pid") or "-"))
                for i in items]
        md = "### 当前监听端口快照\n\n" + _md_table(["端口", "进程", "PID"], rows) \
            + "\n\n---\n\n- [x] 已从内核 LISTEN 状态实时读取\n- [ ] 请确认端口属于预期业务"
        payload = build_payload(
            "new_port", "🆕 当前监听端口快照（%d 个）" % len(details),
            "按当前任务策略实时读取内核 LISTEN 端口。\n时间：%s" % now_text,
            subtitle="内核 LISTEN · 实时读取",
            summary="当前共 %d 个监听端口" % len(details),
            level="active", tone="accent", pc=pc,
            metrics={"ports": {"label": "监听端口", "value": str(len(details))}},
            timeline=[{
                "time": now_text,
                "title": "端口 %s" % i.get("port"),
                "text": "%s (PID %s)" % (i.get("process") or "未知进程", i.get("pid") or "-"),
            } for i in items[:10]],
            markdown=md, footer="PortGuard · 监听端口巡检",
            actions=_actions(_copy_action("复制端口列表", "\n".join(r[0] for r in rows)),
                             _copy_action("复制快照", md)))
        return payload, ""

    if event == "c2":
        try:
            from sentry_daemon import check_c2_compromise_connections
            alerts = check_c2_compromise_connections(force=True) or []
        except Exception:
            alerts = []
        if not alerts:
            return None, "当前未发现 C2 失陷告警"
        timeline = []
        rows = []
        ips = []
        for a in alerts[:10]:
            if not isinstance(a, dict):
                continue
            remote = str(a.get("remote_ip") or a.get("ip") or "未知 IP")
            ips.append(remote)
            detail = "%s · %s · %s" % (
                a.get("direction_desc") or a.get("direction") or "-",
                a.get("process") or "未知进程", a.get("reason") or "可疑连线")
            timeline.append({"time": a.get("time") or now_text, "title": remote,
                             "text": detail[:1000], "tone": "danger"})
            rows.append((remote, str(a.get("local_ip") or "-") + ":" + str(a.get("local_port") or "-"),
                         a.get("direction") or "-", a.get("process") or "-", a.get("reason") or "-"))
        md = "### C2 失陷告警\n\n" + _md_table(
            ["指标", "数值"], [("告警条数", str(len(alerts))), ("检测时间", now_text)]) + "\n\n"
        if rows:
            md += "**活跃连接**\n\n" + _md_table(
                ["远端 IP", "本地地址", "方向", "进程", "原因"], rows) + "\n\n"
        md += "---\n\n- [ ] 立即排查对应进程\n- [ ] 检查出站规则与主机失陷迹象"
        payload = build_payload(
            "c2", "🚨 疑似 C2 反向连线失陷告警（%d 条）" % len(alerts),
            "检测到主机与可疑地址建立连接，请立即排查进程与出站规则。\n时间：%s" % now_text,
            subtitle="严重 · 主机失陷风险",
            summary="发现 %d 条与封禁地址的活跃连接" % len(alerts),
            level="critical", tone="danger", pc=pc,
            metrics={"alerts": {"label": "失陷告警", "value": str(len(alerts)), "tone": "danger"}},
            timeline=timeline, markdown=md, footer="PortGuard · 失陷检测",
            actions=_actions(_copy_action("复制可疑 IP", "\n".join(ips)), _copy_action("复制告警详情", md)))
        return payload, ""

    if event in ("ops", "cluster"):
        cfg = load_config()
        if event == "ops":
            raw_traps = cfg.get("trap_ports") if isinstance(cfg.get("trap_ports"), list) else (cfg.get("traps") or [])
            traps = [t for t in raw_traps if not isinstance(t, dict) or t.get("enabled", True)]
            paused = bool(cfg.get("defense_paused"))
            md = "### 当前运维态势\n\n" + _md_table(
                ["项目", "内容"],
                [("防御模式", str(cfg.get("defense_mode") or "standard")),
                 ("防御状态", "已暂停" if paused else "运行中"),
                 ("诱捕端口", str(len(traps))),
                 ("控制台端口", str(cfg.get("web_port") or 9099)),
                 ("节点", str(cfg.get("node_name") or "本机节点")),
                 ("快照时间", now_text)]) + "\n\n---\n\n- [x] 快照已生成\n- [ ] 请按运维流程跟进"
            payload = build_payload(
                "ops", "⚙️ 当前运维态势",
                "按当前任务策略生成的实时运维快照。\n时间：%s" % now_text,
                subtitle="节点：%s" % str(cfg.get("node_name") or "本机节点"),
                summary="防御%s · 诱捕端口 %d 个" % ("已暂停" if paused else "运行中", len(traps)),
                level="active", tone="warning" if paused else "success", pc=pc,
                metrics={
                    "mode": {"label": "防御模式", "value": str(cfg.get("defense_mode") or "standard")},
                    "paused": {"label": "防御状态", "value": "已暂停" if paused else "运行中",
                               "tone": "warning" if paused else "success"},
                    "traps": {"label": "诱捕端口", "value": str(len(traps))},
                    "web_port": {"label": "控制台端口", "value": str(cfg.get("web_port") or 9099)},
                },
                timeline=[{"time": now_text, "title": "运维快照",
                           "text": "防御%s" % ("已暂停" if paused else "运行中"),
                           "tone": "warning" if paused else "success"}],
                markdown=md, footer="PortGuard · 运维审计",
                actions=_actions(_copy_action("复制运维快照", md)))
            return payload, ""
        cs = cfg.get("cluster_sync") if isinstance(cfg.get("cluster_sync"), dict) else {}
        nodes = cs.get("cluster_nodes") if isinstance(cs.get("cluster_nodes"), list) else []
        rows = [(str(n.get("ip") or "-"), str(n.get("port") or "-"), str(n.get("remark") or "-"),
                 str(n.get("status") or "-")) for n in nodes[:10] if isinstance(n, dict)]
        md = "### 当前集群态势\n\n" + _md_table(
            ["指标", "内容"],
            [("集群同步", "已启用" if cs.get("enabled") else "未启用"),
             ("协同节点", str(len(nodes))), ("快照时间", now_text)]) + "\n\n"
        if rows:
            md += "**协同节点**\n\n" + _md_table(["节点 IP", "端口", "备注", "状态"], rows) + "\n\n"
        md += "---\n\n- [x] 集群快照已生成\n- [ ] 请确认各节点策略一致"
        payload = build_payload(
            "cluster", "🌐 当前集群态势（%d 个节点）" % len(nodes),
            "按当前任务策略生成的实时集群快照。\n时间：%s" % now_text,
            subtitle="集群同步：%s" % ("已启用" if cs.get("enabled") else "未启用"),
            summary="当前 %d 个协同节点" % len(nodes),
            level="active", tone="indigo", pc=pc,
            timeline=[{
                "time": now_text,
                "title": str(n.get("ip") or "未知节点"),
                "text": "端口 %s · %s" % (n.get("port") or "-", n.get("remark") or "协同节点"),
            } for n in nodes[:10] if isinstance(n, dict)],
            markdown=md, footer="PortGuard · 集群协同",
            metrics={"enabled": {"label": "集群同步", "value": "已启用" if cs.get("enabled") else "未启用"},
                     "nodes": {"label": "协同节点", "value": str(len(nodes))}},
            actions=_actions(_copy_action("复制集群快照", md)))
        return payload, ""

    if event == "report":
        return _build_report_payload(pc, task), ""

    return None, "策略 %s 无可用数据源" % event


def push_now_task(cfg=None, task=None):
    """控制台「立即推送」：用当前真实数据生成该任务各策略的消息并同步发送。"""
    pc = get_poster_config(cfg)
    task = task if isinstance(task, dict) else {}
    pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return {"success": False, "msg": "请先启用 Poster 推送"}
    events = [str(e) for e in (task.get("events") or []) if str(e) in TASK_STRATEGIES]
    if not events:
        return {"success": False, "msg": "任务没有有效的推送策略"}
    target = _target_channel(pc)
    results = []
    for event in events:
        if event == "live_card":
            ok, msg = _push_live_card_sync(pc, task)
        else:
            payload, note = _build_task_payload(event, pc, task)
            if payload is None:
                results.append((event, False, note))
                continue
            ok, msg = _send_sync(payload, pc)
        results.append((event, ok, msg))
    success = any(ok for _, ok, _ in results)
    parts = []
    for event, ok, msg in results:
        label = _STRATEGY_LABELS.get(event, event)
        parts.append("%s：%s" % (label, ("已推送到 %s" % target) if ok else (msg or "无数据")))
    return {"success": success, "msg": "；".join(parts)}


# ---------------------------------------------------------------------------
# 具体事件
# ---------------------------------------------------------------------------

def _level_tone(level):
    text = str(level or "")
    if "极高危" in text or "严重" in text or "高危" in text:
        return "danger"
    if "中危" in text or "警告" in text:
        return "warning"
    return "accent"


def notify_ban(ip, reason="", level="", port=0, country="", category="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    ip = str(ip or "-")
    level = str(level or "高危")
    reason = str(reason or "未知")
    port_text = str(port or "-")
    country = str(country or "分析中")
    category = str(category or "端口探测")
    body = "攻击 IP %s 命中 %s（%s），已由内核封禁。" % (ip, port_text, reason)
    metrics = {
        "ip": {"label": "攻击 IP", "value": ip[:120], "tone": "danger"},
        "port": {"label": "目标端口", "value": port_text[:120]},
        "level": {"label": "威胁等级", "value": level[:60], "tone": _level_tone(level)},
        "country": {"label": "来源地域", "value": country[:120]},
    }
    md = "### 拦截详情\n\n" + _md_table(
        ["项目", "内容"],
        [("攻击 IP", "`%s`" % ip), ("目标端口", port_text), ("威胁等级", level),
         ("命中原因", reason), ("来源地域", country), ("攻击类型", category),
         ("拦截时间", now)]) + "\n\n---\n\n- [x] 内核封禁已下发\n- [ ] 建议复核来源 IP 与业务影响"
    ok = notify(
        "ban", "🛡️ 已阻断恶意地址 %s" % ip, body,
        subtitle="%s · %s · %s" % (level, port_text, reason),
        summary="%s 命中 %s，已由内核封禁" % (ip, port_text),
        level=_level_of(level or "高危"), tone=_level_tone(level),
        metrics=metrics,
        timeline=[{"time": now, "title": "触发封禁", "text": reason, "tone": "danger"}],
        markdown=md,
        footer="PortGuard · 内核主动诱捕防御",
        tags=[category, country],
        actions=_actions(_copy_action("复制攻击 IP", ip), _copy_action("复制拦截详情", md)),
        cfg=cfg)
    _record_ban(ip, cfg)
    return ok


def _record_ban(ip, cfg=None):
    pc = get_poster_config(cfg)
    if not pc.get("enabled"):
        return
    now = time.time()
    raw_tasks = pc.get("tasks")
    to_fire_tasks = []
    fire_legacy = None

    with _RECENT_BANS_LOCK:
        _RECENT_BANS.append((now, str(ip)))
        if isinstance(raw_tasks, list):
            wave_tasks = [t for t in raw_tasks
                          if isinstance(t, dict) and t.get("enabled")
                          and t.get("type") == "realtime" and "wave" in (t.get("events") or [])]
            for task in wave_tasks:
                tid = str(task.get("id") or "wave")
                window = _clamp_int(task.get("window"), 60, 5, 86400)
                threshold = _clamp_int(task.get("threshold"), 8, 2, 1000)
                recent_ips = {x[1] for x in _RECENT_BANS if now - x[0] <= window}
                last_ts = _LAST_WAVE_TS_BY_TASK.get(tid, 0.0)
                if len(recent_ips) >= threshold and now - last_ts >= window:
                    _LAST_WAVE_TS_BY_TASK[tid] = now
                    to_fire_tasks.append((task, len(recent_ips), window, threshold))
        elif pc.get("notify_wave"):
            window = max(5, int(pc.get("wave_window_seconds") or 60))
            threshold = max(2, int(pc.get("wave_threshold") or 8))
            recent_ips = {x[1] for x in _RECENT_BANS if now - x[0] <= window}
            global _LAST_WAVE_TS
            if len(recent_ips) >= threshold and now - _LAST_WAVE_TS >= window:
                _LAST_WAVE_TS = now
                fire_legacy = (len(recent_ips), window, threshold)

    # 在释放锁后再查 SQLite 并异步推送，避免持锁阻塞封禁主链路
    for task, count, window, threshold in to_fire_tasks:
        try:
            _send_wave_for_pc(count, window, threshold, _task_pc(pc, task))
        except Exception:
            pass
    if fire_legacy is not None:
        count, window, threshold = fire_legacy
        try:
            notify_wave(count, window, cfg=cfg, threshold=threshold)
        except Exception:
            pass


def _build_wave_kwargs(count, window, threshold):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    percent = min(100, int(count * 100 / threshold))
    recent = _query_all(
        "SELECT ip, port, level, attack_time, timestamp FROM events "
        "WHERE status = 'BANNED' AND timestamp >= ? ORDER BY timestamp DESC LIMIT 6",
        (int(time.time()) - window,))
    ips = [str(r.get("ip") or "-") for r in recent]
    timeline = [{
        "time": r.get("attack_time") or now,
        "title": str(r.get("ip") or "未知 IP"),
        "text": "端口 %s · %s" % (r.get("port") or "-", r.get("level") or "未知等级"),
        "tone": "danger",
    } for r in recent]
    md = "### 攻击潮概览\n\n" + _md_table(
        ["指标", "数值"],
        [("窗口封禁 IP", str(count)), ("统计窗口", "%d 秒" % window),
         ("告警阈值", "%d 个 IP" % threshold), ("触发时间", now)]) + "\n\n"
    if ips:
        md += "**窗口内最新封禁**\n\n" + _md_table(["时间", "IP", "端口", "等级"], [
            (r.get("attack_time") or "-", r.get("ip") or "-", r.get("port") or "-", r.get("level") or "-")
            for r in recent]) + "\n\n"
    md += "---\n\n处置建议：\n\n- [ ] 检查云安全组与业务暴露面\n- [ ] 确认是否为正常业务探测\n- [ ] 必要时上调诱捕阈值"
    return {
        "title": "🚨 攻击潮聚合告警：%d 个地址在 %d 秒内被阻断" % (count, window),
        "body": "短时间内出现大量封禁事件：%d 个 IP / %d 秒。建议检查云安全组与业务暴露面。" % (count, window),
        "subtitle": "%d 秒窗口 · 阈值 %d · 已触发" % (window, threshold),
        "summary": "%d 个 IP 在 %d 秒内被阻断，超过阈值 %d" % (count, window, threshold),
        "level": "critical",
        "tone": "danger",
        "tags": ["攻击潮"],
        "metrics": {
            "ips": {"label": "窗口封禁 IP", "value": str(count), "tone": "danger"},
            "window": {"label": "统计窗口", "value": str(window), "unit": "秒"},
            "threshold": {"label": "告警阈值", "value": str(threshold), "unit": "个 IP"},
        },
        "progress": {"label": "攻击潮阈值进度", "status": "%d / %d IP" % (count, threshold),
                     "percent": percent, "tone": "danger"},
        "timeline": timeline,
        "markdown": md,
        "footer": "PortGuard · 攻击潮聚合",
        "actions": _actions(_copy_action("复制攻击 IP", "\n".join(ips)), _copy_action("复制告警详情", md)),
    }


def _send_wave_for_pc(count, window_seconds, threshold, pc):
    threshold = max(2, int(threshold or 8))
    window = max(5, int(window_seconds or 60))
    kw = _build_wave_kwargs(count, window, threshold)
    title = kw.pop("title")
    body = kw.pop("body")
    return _send_event("wave", title, body, pc=pc, **kw)


def notify_wave(count, window_seconds, cfg=None, threshold=None):
    threshold = max(2, int(threshold or get_poster_config(cfg).get("wave_threshold") or 8))
    window = max(5, int(window_seconds or 60))
    kw = _build_wave_kwargs(count, window, threshold)
    title = kw.pop("title")
    body = kw.pop("body")
    return notify("wave", title, body, cfg=cfg, **kw)


def notify_unban(ip, operator="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    ip = str(ip or "-")
    operator = str(operator or "控制台")
    md = "### 解封记录\n\n" + _md_table(
        ["项目", "内容"], [("已解封 IP", "`%s`" % ip), ("操作人", operator), ("解封时间", now)]) \
        + "\n\n---\n\n- [x] 已从封禁列表移除\n- [ ] 建议确认该 IP 后续访问行为"
    return notify(
        "unban", "🔓 已解封 %s" % ip,
        "操作人：%s\n时间：%s" % (operator, now),
        subtitle="操作人：%s" % operator,
        summary="%s 已由 %s 解封" % (ip, operator),
        level="passive", tone="success", cfg=cfg,
        metrics={"ip": {"label": "已解封 IP", "value": ip[:120], "tone": "success"},
                 "operator": {"label": "操作人", "value": operator[:120]}},
        timeline=[{"time": now, "title": "人工解封", "text": "操作人：%s" % operator, "tone": "success"}],
        markdown=md,
        footer="PortGuard · 封禁管理",
        actions=_actions(_copy_action("复制 IP", ip)))


def notify_new_port(port, name="", process="", pid=0, action="", cfg=None, proc_name=""):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    port = str(port or "-")
    name = str(name or "-")
    process = str(process or proc_name or "-")
    action = str(action or "已自动纳管")
    md = "### 新增监听端口\n\n" + _md_table(
        ["项目", "内容"],
        [("端口", port), ("服务", name), ("进程", process), ("PID", str(pid or "-")),
         ("处置", action), ("发现时间", now)]) + "\n\n---\n\n- [x] 已纳入监听端口巡检\n- [ ] 请确认该服务属于预期业务"
    return notify(
        "new_port", "🆕 检测到新增监听端口 %s" % port,
        "服务：%s\n进程：%s (PID %s)\n处置：%s" % (name, process, pid or "-", action),
        subtitle="%s · %s" % (name, process),
        summary="发现新增监听端口 %s（%s）" % (port, name),
        level="active", tone="accent", cfg=cfg,
        metrics={"port": {"label": "端口", "value": port},
                 "service": {"label": "服务", "value": name[:120]}},
        timeline=[{"time": now, "title": "端口 %s" % port, "text": "%s (PID %s)" % (process, pid or "-")}],
        markdown=md,
        footer="PortGuard · 监听端口巡检",
        actions=_actions(_copy_action("复制端口", port), _copy_action("复制详情", md)))


def _c2_fingerprint(alerts):
    parts = []
    for item in alerts[:20]:
        if not isinstance(item, dict):
            continue
        parts.append("%s:%s:%s:%s" % (
            item.get("remote_ip") or item.get("ip") or "",
            item.get("local_port") or "",
            item.get("direction") or "",
            item.get("pid") or "",
        ))
    parts.sort()
    return "|".join(parts)


def notify_c2(alerts, cfg=None, force=False):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    alerts = alerts if isinstance(alerts, (list, tuple)) else []
    if not alerts:
        return False
    if not force:
        fp = _c2_fingerprint(alerts)
        now_mono = time.monotonic()
        with _C2_LAST_LOCK:
            global _C2_LAST_FP, _C2_LAST_TS
            if fp and fp == _C2_LAST_FP and (now_mono - _C2_LAST_TS) < _C2_COOLDOWN_SECONDS:
                return False
            _C2_LAST_FP = fp
            _C2_LAST_TS = now_mono
    count = len(alerts) or 1
    timeline = []
    rows = []
    ips = []
    for item in alerts[:10]:
        if not isinstance(item, dict):
            continue
        remote = str(item.get("remote_ip") or item.get("ip") or "未知 IP")
        ips.append(remote)
        detail = "%s · %s · %s" % (
            item.get("direction_desc") or item.get("direction") or "-",
            item.get("process") or "未知进程", item.get("reason") or "可疑连线")
        timeline.append({"time": item.get("time") or now, "title": remote, "text": detail[:1000], "tone": "danger"})
        rows.append((remote, str(item.get("local_ip") or "-") + ":" + str(item.get("local_port") or "-"),
                     item.get("direction") or "-", item.get("process") or "-", item.get("reason") or "-"))
    md = "### C2 失陷告警\n\n" + _md_table(
        ["指标", "数值"], [("告警条数", str(count)), ("检测时间", now)]) + "\n\n"
    if rows:
        md += "**活跃连接**\n\n" + _md_table(["远端 IP", "本地地址", "方向", "进程", "原因"], rows) + "\n\n"
    md += "---\n\n- [ ] 立即排查对应进程\n- [ ] 检查出站规则与主机失陷迹象"
    return notify(
        "c2", "🚨 疑似 C2 反向连线失陷告警（%d 条）" % count,
        "检测到主机与可疑地址建立连接，请立即排查进程与出站规则。",
        subtitle="严重 · 主机失陷风险",
        summary="发现 %d 条与封禁地址的活跃连接" % count,
        level="critical", tone="danger", cfg=cfg,
        metrics={"alerts": {"label": "失陷告警", "value": str(count), "tone": "danger"},
                 "checked": {"label": "检测时间", "value": now}},
        timeline=timeline,
        markdown=md,
        footer="PortGuard · 失陷检测",
        actions=_actions(_copy_action("复制可疑 IP", "\n".join(ips)), _copy_action("复制告警详情", md)))


def notify_ops(action, detail="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    action = str(action or "运维事件")
    detail = str(detail or "")
    node = str((get_poster_config(cfg)).get("source") or "portguard")
    md = "### 运维事件\n\n" + _md_table(
        ["项目", "内容"], [("事件", action), ("详情", detail or "-"), ("节点", node), ("时间", now)]) \
        + "\n\n---\n\n- [x] 事件已记录并推送\n- [ ] 请按运维流程跟进"
    return notify(
        "ops", "⚙️ 运维事件：%s" % action,
        "%s\n时间：%s" % (detail, now),
        subtitle="节点：%s" % node,
        summary="%s · %s" % (action, detail[:80]),
        level="active", tone="accent", cfg=cfg,
        metrics={"event": {"label": "事件", "value": action[:120]},
                 "node": {"label": "节点", "value": node[:120]}},
        timeline=[{"time": now, "title": action, "text": detail or "运维事件已触发"}],
        markdown=md,
        footer="PortGuard · 运维审计",
        actions=_actions(_copy_action("复制事件详情", md)))


def notify_cluster(action, detail="", cfg=None):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    action = str(action or "集群事件")
    detail = str(detail or "")
    node = str((get_poster_config(cfg)).get("source") or "portguard")
    md = "### 集群与策略事件\n\n" + _md_table(
        ["项目", "内容"], [("事件", action), ("详情", detail or "-"), ("本地节点", node), ("时间", now)]) \
        + "\n\n---\n\n- [x] 集群事件已记录\n- [ ] 请确认各节点策略一致"
    return notify(
        "cluster", "🌐 集群与策略事件：%s" % action,
        "%s\n节点：%s" % (detail, node),
        subtitle="本地节点：%s" % node,
        summary="集群事件：%s" % action,
        level="active", tone="indigo", cfg=cfg,
        metrics={"event": {"label": "事件", "value": action[:120]},
                 "node": {"label": "本地节点", "value": node[:120]}},
        timeline=[{"time": now, "title": action, "text": detail or "集群事件已触发", "tone": "indigo"}],
        markdown=md,
        footer="PortGuard · 集群协同",
        actions=_actions(_copy_action("复制事件详情", md)))


# ---------------------------------------------------------------------------
# 统计、实时卡与周期报表
# ---------------------------------------------------------------------------

def _natural_day_start():
    """返回本地时区当天 00:00:00 的 Unix 时间戳（自然日起点）。"""
    now = time.localtime()
    return int(time.mktime((now.tm_year, now.tm_mon, now.tm_mday, 0, 0, 0, 0, 0, -1)))


_REPORT_STATE_KEY = "daily_report_date"


def get_report_sent_date(state_key=None):
    """读取持久化的日报发送日期（YYYY-MM-DD，本地时区）。"""
    conn = None
    try:
        conn = get_db()
        conn.execute("CREATE TABLE IF NOT EXISTS poster_state (key TEXT PRIMARY KEY, value TEXT)")
        row = conn.execute("SELECT value FROM poster_state WHERE key = ?",
                           (state_key or _REPORT_STATE_KEY,)).fetchone()
        return str(row[0]) if row and row[0] else ""
    except Exception:
        return ""
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass


def mark_report_sent(date_str, state_key=None):
    """持久化记录日报发送日期，避免服务重启后当天重复推送。"""
    conn = None
    try:
        conn = get_db()
        conn.execute("CREATE TABLE IF NOT EXISTS poster_state (key TEXT PRIMARY KEY, value TEXT)")
        key = state_key or _REPORT_STATE_KEY
        conn.execute("INSERT OR REPLACE INTO poster_state (key, value) VALUES (?, ?)",
                     (key, str(date_str)))
        conn.commit()
        if key == _REPORT_STATE_KEY:
            global _LAST_REPORT_DATE
            _LAST_REPORT_DATE = str(date_str)
        return True
    except Exception:
        return False
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass


def should_send_daily_report(pc, today=None, sent_date=None, hour=None):
    """判断当前是否满足日报发送条件（纯函数，便于测试）。"""
    pc = pc or {}
    today = today or time.strftime("%Y-%m-%d")
    if sent_date is None:
        sent_date = get_report_sent_date() or _LAST_REPORT_DATE
    if hour is None:
        raw_hour = pc.get("report_hour")
        hour = _clamp_int(9 if raw_hour is None else raw_hour, 9, 0, 23)
    else:
        hour = _clamp_int(hour, 9, 0, 23)
    try:
        current_hour = time.localtime().tm_hour
    except Exception:
        current_hour = 0
    return bool(pc.get("enabled") and pc.get("notify_report")
                and current_hour >= hour and sent_date != today)


def collect_stats(include_details=False):
    """从 SQLite 汇总今日安全数据，供实时卡和日报使用。

    统计窗口为本地时区自然日（当天 00:00 起），而非滚动 24 小时。
    """
    result = {"today_events": 0, "today_ips": 0, "active_bans": 0,
              "top_country": "-", "top_port": "-", "top_port_name": "",
              "ban_details": []}
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        day_start = _natural_day_start()
        cur.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM events WHERE timestamp >= ?", (day_start,))
        row = cur.fetchone()
        if row:
            result["today_events"] = int(row[0] or 0)
            result["today_ips"] = int(row[1] or 0)
        cur.execute("SELECT COUNT(*) FROM blacklist WHERE ban_expire IS NULL OR ban_expire > ?", (int(time.time()),))
        row = cur.fetchone()
        if row:
            result["active_bans"] = int(row[0] or 0)
        cur.execute("SELECT country, COUNT(*) AS c FROM events WHERE timestamp >= ? AND country NOT IN ('', '未知地域', '分析中...') GROUP BY country ORDER BY c DESC LIMIT 1", (day_start,))
        row = cur.fetchone()
        if row:
            result["top_country"] = str(row[0] or "-")
        cur.execute("SELECT port, port_name, COUNT(*) AS c FROM events WHERE timestamp >= ? GROUP BY port, port_name ORDER BY c DESC LIMIT 1", (day_start,))
        row = cur.fetchone()
        if row:
            result["top_port"] = str(row[0] or "-")
            result["top_port_name"] = str(row[1] or "")
        if include_details:
            cur.execute(
                "SELECT e.ip, e.port, e.port_name, e.category, e.level, e.attack_time, b.reason "
                "FROM events e LEFT JOIN blacklist b ON b.ip = e.ip "
                "WHERE e.timestamp >= ? ORDER BY e.timestamp DESC LIMIT 20",
                (day_start,))
            for row in cur.fetchall():
                result["ban_details"].append({
                    "ip": str(row[0] or "-"),
                    "port": str(row[1] or "-"),
                    "port_name": str(row[2] or ""),
                    "category": str(row[3] or ""),
                    "level": str(row[4] or ""),
                    "attack_time": str(row[5] or ""),
                    "reason": str(row[6] or ""),
                })
    except Exception:
        pass
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
    return result


def _build_live_card_payload(pc, task=None):
    """用当前统计生成实时卡载荷，供周期任务与立即推送共用。"""
    stats = collect_stats()
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    threshold = _clamp_int((task or {}).get("threshold") or pc.get("wave_threshold"), 8, 2, 1000)
    percent = min(100, int(stats["today_events"] * 100 / threshold))
    md = "### 安全概览\n\n" + _md_table(
        ["指标", "数值"],
        [("统计周期", "本地自然日 00:00 至今"),
         ("安全事件", str(stats["today_events"])),
         ("攻击 IP", str(stats["today_ips"])),
         ("生效封禁", str(stats["active_bans"])),
         ("高频地域", stats["top_country"]),
         ("高频端口", str(stats["top_port"])),
         ("更新时间", now)])
    payload = build_payload(
        "ops", "PortGuard 安全概览", "今日 00:00 至今威胁态势（实时卡静默更新）",
        subtitle="本地自然日 · 静默看板",
        summary="今日 %d 条事件 / %d 个攻击 IP / %d 个生效封禁" % (
            stats["today_events"], stats["today_ips"], stats["active_bans"]),
        level="active", tone="accent", pc=pc,
        metrics={
            "events": {"label": "今日事件", "value": str(stats["today_events"]), "tone": "accent"},
            "ips": {"label": "攻击 IP", "value": str(stats["today_ips"]), "tone": "warning"},
            "bans": {"label": "生效封禁", "value": str(stats["active_bans"]), "tone": "danger"},
            "country": {"label": "Top 地域", "value": stats["top_country"][:120]},
            "port": {"label": "Top 端口", "value": str(stats["top_port"])},
        },
        progress={"label": "攻击潮阈值进度",
                  "status": "%d / %d 次" % (stats["today_events"], threshold),
                  "percent": percent, "tone": "warning"},
        timeline=[{"time": now, "title": "快照更新", "text": "威胁态势已刷新"}],
        markdown=md,
        footer="PortGuard · 实时安全概览",
        card_key=_task_card_key(task) if task is not None else OVERVIEW_CARD_KEY,
    )
    payload["notify"] = False
    payload["kind"] = "live_card"
    payload["card_mode"] = "monitor"
    payload["card_state"] = "live"
    card_key = _task_card_key(task) if task is not None else OVERVIEW_CARD_KEY
    return payload, card_key


def _push_live_card_sync(pc, task=None):
    """立即推送：同步刷新实时卡并返回结果。"""
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok:
        return False, err
    if not str(pc.get("push_key") or "").strip():
        return False, "未配置 Poster Push Key"
    payload, card_key = _build_live_card_payload(pc, task)
    try:
        result = _build_client(pc).upsert_live_card(card_key, payload)
        return True, str(result.get("msg") or result.get("message") or "实时卡已刷新")
    except Exception as exc:
        return False, "实时卡刷新失败: %s" % str(exc)[:200]


def update_live_card(cfg=None, task=None):
    """创建/静默刷新安全概览实时卡，默认不弹通知、不增加未读。"""
    pc = get_poster_config(cfg)
    if task is not None:
        pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return False
    if task is None and not pc.get("live_card_enabled"):
        return False
    ok, err = validate_endpoint(pc.get("base_url"), pc.get("allow_private_endpoint"))
    if not ok or not str(pc.get("push_key") or "").strip():
        return False
    payload, card_key = _build_live_card_payload(pc, task)
    if not _SEMA.acquire(blocking=False):
        return False
    def _runner():
        try:
            _build_client(pc).upsert_live_card(card_key, payload)
        except Exception:
            pass
        finally:
            _SEMA.release()
    try:
        threading.Thread(target=_runner, daemon=True, name="PosterCard").start()
    except Exception:
        _SEMA.release()
        return False
    return True


def _build_report_payload(pc, task=None):
    """用当前自然日统计生成日报载荷，供周期任务与立即推送共用。"""
    stats = collect_stats(include_details=True)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    details = stats["ban_details"]
    threshold = _clamp_int((task or {}).get("threshold") or pc.get("wave_threshold"), 8, 2, 1000)
    percent = min(100, int(stats["today_events"] * 100 / threshold))
    md = "### PortGuard 安全日报\n\n**统计周期**：本地自然日（00:00 至今）\n\n"
    md += _md_table(["指标", "数值"], [
        ("安全事件", str(stats["today_events"])),
        ("攻击 IP", str(stats["today_ips"])),
        ("当前生效封禁", str(stats["active_bans"])),
        ("高频来源地域", stats["top_country"]),
        ("高频目标端口", "%s %s" % (stats["top_port"], stats["top_port_name"])),
        ("生成时间", now),
    ])
    if details:
        md += "\n\n**今日拦截明细（最近 %d 条）**\n\n" % len(details)
        md += _md_table([
            "时间", "IP", "目标端口", "等级", "原因"],
            [(d["attack_time"], d["ip"],
              "/".join(x for x in (d["port"], d["port_name"]) if x),
              d["level"] or "未知等级",
              d["reason"] or d["category"] or "端口探测") for d in details])
    md += "\n\n---\n\n- [x] 已完成本地自然日统计\n- [ ] 建议复核高频攻击来源"
    timeline = [{
        "time": d["attack_time"],
        "title": "%s → %s" % (d["ip"], "/".join(x for x in (d["port"], d["port_name"]) if x)),
        "text": "%s · %s" % (d["level"] or "未知等级", d["reason"] or d["category"] or "端口探测"),
        "tone": "danger",
    } for d in details[:10]]
    return build_payload(
        "report", "📊 PortGuard 安全日报", "今日威胁态势汇总（本地自然日）",
        subtitle="本地自然日 · 00:00 至今",
        summary="今日 %d 条事件 / %d 个攻击 IP / %d 个生效封禁" % (
            stats["today_events"], stats["today_ips"], stats["active_bans"]),
        level="active", tone="accent", pc=pc,
        metrics={
            "events": {"label": "安全事件", "value": str(stats["today_events"]), "tone": "accent"},
            "ips": {"label": "攻击 IP", "value": str(stats["today_ips"]), "tone": "warning"},
            "bans": {"label": "生效封禁", "value": str(stats["active_bans"]), "tone": "danger"},
            "country": {"label": "高频地域", "value": stats["top_country"][:120]},
            "port": {"label": "高频端口", "value": str(stats["top_port"])},
        },
        progress={"label": "攻击潮阈值进度",
                  "status": "%d / %d 次" % (stats["today_events"], threshold),
                  "percent": percent, "tone": "warning"},
        timeline=timeline,
        markdown=md,
        footer="PortGuard · 每日安全日报",
        actions=_actions(_copy_action("复制日报", md)),
    )


def send_daily_report(cfg=None, task=None, sync=False):
    pc = get_poster_config(cfg)
    if task is not None:
        pc = _task_pc(pc, task)
    if not pc.get("enabled"):
        return False
    payload = _build_report_payload(pc, task)
    if sync:
        ok, _ = _send_sync(payload, pc)
        return ok
    return _dispatch_async(payload, pc)


def _run_live_card_tick(now_mono=None):
    """单次实时卡调度步进（按每个任务自身 interval 独立计时，便于测试与热配置生效）。"""
    now_mono = time.monotonic() if now_mono is None else float(now_mono)
    pc = get_poster_config()
    if not pc.get("enabled"):
        return 15
    raw_tasks = pc.get("tasks")
    next_wait = 30.0
    if isinstance(raw_tasks, list):
        tasks = [t for t in raw_tasks
                 if isinstance(t, dict) and t.get("enabled")
                 and t.get("type") == "scheduled"
                 and "live_card" in (t.get("events") or [])]
        active_ids = set()
        for task in tasks:
            tid = str(task.get("id") or "default")
            active_ids.add(tid)
            interval = max(30, _clamp_int(task.get("interval"), 60, 30, 86400))
            last_run = _LIVE_CARD_LAST_RUN.get(tid)
            if last_run is None or (now_mono - last_run) >= interval:
                if update_live_card({"poster_push": pc}, task):
                    _LIVE_CARD_LAST_RUN[tid] = now_mono
                next_wait = min(next_wait, float(interval))
            else:
                next_wait = min(next_wait, max(5.0, interval - (now_mono - last_run)))
        for stale in [k for k in list(_LIVE_CARD_LAST_RUN) if k not in active_ids]:
            _LIVE_CARD_LAST_RUN.pop(stale, None)
    elif pc.get("live_card_enabled"):
        interval = max(30, int(pc.get("live_card_interval_seconds") or 60))
        last_run = _LIVE_CARD_LAST_RUN.get("__legacy__")
        if last_run is None or (now_mono - last_run) >= interval:
            if update_live_card({"poster_push": pc}):
                _LIVE_CARD_LAST_RUN["__legacy__"] = now_mono
            next_wait = min(next_wait, float(interval))
        else:
            next_wait = min(next_wait, max(5.0, interval - (now_mono - last_run)))
    return max(5, min(30, int(next_wait)))


def _live_card_loop():
    while True:
        sleep_sec = 15
        try:
            sleep_sec = _run_live_card_tick()
        except Exception:
            pass
        time.sleep(sleep_sec)


def _run_daily_report_tick(today=None):
    """单次日报调度步进：确认真实送达后才落盘标记今日已发。"""
    pc = get_poster_config()
    if not pc.get("enabled"):
        return 0
    sent_count = 0
    today = today or time.strftime("%Y-%m-%d")
    raw_tasks = pc.get("tasks")
    if isinstance(raw_tasks, list):
        tasks = [t for t in raw_tasks
                 if isinstance(t, dict) and t.get("enabled")
                 and t.get("type") == "scheduled"
                 and "report" in (t.get("events") or [])]
        check_pc = dict(pc)
        check_pc["notify_report"] = True
        for task in tasks:
            state_key = "daily_report_date:" + str(task.get("id") or "task")
            if should_send_daily_report(check_pc, today=today, hour=task.get("hour", 9),
                                        sent_date=get_report_sent_date(state_key)):
                if send_daily_report({"poster_push": pc}, task, sync=True):
                    mark_report_sent(today, state_key)
                    sent_count += 1
    elif should_send_daily_report(pc, today=today):
        if send_daily_report({"poster_push": pc}, sync=True):
            mark_report_sent(today)
            sent_count += 1
    return sent_count


def _daily_report_loop():
    while True:
        try:
            _run_daily_report_tick()
        except Exception:
            pass
        time.sleep(300)


def _has_enabled_event_subscription(pc, event):
    if not pc.get("enabled"):
        return False
    raw_tasks = pc.get("tasks")
    if isinstance(raw_tasks, list):
        return any(
            isinstance(t, dict) and t.get("enabled")
            and t.get("type") == "realtime" and event in (t.get("events") or [])
            for t in raw_tasks
        )
    switch = _EVENT_SWITCH.get(event)
    return bool(pc.get(switch)) if switch else False


def _c2_watch_loop():
    """后台定期执行 C2 反向连线巡检，避免仅打开控制台页面时才触发告警。"""
    while True:
        try:
            pc = get_poster_config()
            if _has_enabled_event_subscription(pc, "c2"):
                from sentry_daemon import check_c2_compromise_connections
                alerts = check_c2_compromise_connections(force=True) or []
                if alerts:
                    notify_c2(alerts, cfg={"poster_push": pc})
        except Exception:
            pass
        time.sleep(60)


def start_workers():
    """幂等启动后台任务；由 web_server.run_server() 调用。"""
    global _WORKERS_STARTED
    with _WORKERS_LOCK:
        if _WORKERS_STARTED:
            return
        _WORKERS_STARTED = True
    threading.Thread(target=_live_card_loop, daemon=True, name="PosterLiveCard").start()
    threading.Thread(target=_daily_report_loop, daemon=True, name="PosterDailyReport").start()
    threading.Thread(target=_c2_watch_loop, daemon=True, name="PosterC2Watch").start()
